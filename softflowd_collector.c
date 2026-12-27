/*
 * Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp> All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/**
 * @file softflowd_collector.c
 * @brief A flow collector: prints the NetFlow v1, v5, v9 and IPFIX flows that
 *   arrive on a UDP port, as CSV with the column names of "nfdump -o csv", or
 *   with -t as the text lines of the old collector.pl.
 *
 * It does the same as tools/softflowd_collector.py, and needs no Python or
 * Perl: the output of the two is the same (the exceptions are listed in
 * tools/README.md).
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

/** The recommended replacement of _BSD_SOURCE on Linux. */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE /* It is recommended to use instead of _BSD_SOURCE on Linux */
#endif

#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>

#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "softflowd_collector.h"

/** The CSV header line. */
/** Enterprise number of the reverse elements of a biflow (RFC 5103). */
#define PEN_REVERSE 29305
#define CSV_HEADER "ts,te,td,sa,da,sp,dp,pr,flg,stos,ipkt,ibyt,in,out,x"
/** The largest UDP datagram. */
#define MAX_DATAGRAM 65535
/** The length of the text of an exporter address. */
#define ADDR_LEN 64

/* Field type numbers shared by NetFlow v9 and IPFIX (RFC 3954 and the IANA
 * IPFIX registry); only the ones that are mapped to a CSV column. */
#define T_OCTETS 1
#define T_PACKETS 2
#define T_PROTO 4
#define T_TOS 5
#define T_TCP_FLAGS 6
#define T_SPORT 7
#define T_SRC4 8
#define T_INPUT 10
#define T_DPORT 11
#define T_DST4 12
#define T_OUTPUT 14
#define T_LAST 21
#define T_FIRST 22
#define T_SRC6 27
#define T_DST6 28
#define T_ICMP4 32
#define T_ICMP6 139
#define T_FLOW_START_MS 152
#define T_FLOW_END_MS 153
#define T_SYSTEM_INIT_MS 160

#define IPPROTO_ICMP_NO 1
#define IPPROTO_ICMPV6_NO 58

/** The length of a variable length field in a template (RFC 7011). */
#define VARIABLE_LEN 0xFFFF

/** The earliest and the latest time (in ms) that is printed: years 1 to 9999. */
#define MS_MIN (-62135596800000LL)
#define MS_MAX 253402300799999LL

/** A name and a value that are shown in the last column ("x"). */
struct kv {
  char key[24];
  char *val;
};

/** A decoded flow. */
struct flow {
  char sa[48];
  char da[48];
  uint64_t sp, dp, pr, flg, stos, ipkt, ibyt, in, out;
  int has_first_ms, has_last_ms; /**< the time is known and can be printed */
  int64_t first_ms, last_ms;     /**< start and end, in ms since the epoch */
  int has_first_up, has_last_up; /**< the exporter sent a time of its uptime */
  uint64_t first_up, last_up;    /**< start and end, in ms of the uptime */
  struct kv *extra;
  size_t nextra, capextra;
};

/** The flows of one datagram. */
struct flows {
  struct flow *v;
  size_t n, cap;
};

/** The type and the length of a field of a template. */
struct spec {
  uint16_t type, len;
  uint32_t pen; /**< enterprise number; 0 for the elements of IANA */
};

/** A template (or options template) of an exporter. */
struct tmpl {
  int version;
  char exporter[ADDR_LEN];
  uint32_t domain;
  uint16_t id;
  int options;
  size_t nfields;
  struct spec *fields;
};

/** The systemInitTimeMilliseconds of an exporter and an observation domain. */
struct sysinit {
  char exporter[ADDR_LEN];
  uint32_t domain;
  uint64_t value;
};

/** The sequence number expected next from one source, for --log-sequence-gaps. */
struct seqstate {
  char exporter[ADDR_LEN];
  uint16_t port;
  uint32_t domain;
  int version;
  uint32_t next;
};

/** The state of the decoder: templates and the notes of the last datagram. */
struct decoder {
  struct tmpl *tmpls;
  size_t ntmpls, captmpls;
  struct sysinit *sysinits;
  size_t nsysinits, capsysinits;
  char **notes;
  size_t nnotes, capnotes;
  int has_header; /**< the last datagram was decoded */
  int version;    /**< and this is its version */
  int has_seq;    /**< it has a sequence number */
  uint32_t seq;
  uint16_t port;       /**< source port of the datagram, set by the caller */
  uint32_t records;    /**< Data Records of the last datagram */
  int records_unknown; /**< a data set had no template: not all were counted */
  struct seqstate *seqs;
  size_t nseqs, capseqs;
  collector_record_fn *record_fn; /**< given the records of accepted messages */
  void *record_ctx;
  uint32_t export_time; /**< of the message being decoded */
  char gap[200];        /**< sequence gap of the last datagram, or "" */
};

/** A field of a data record: the type and the value, which may be cut. */

/** How the times of a flow are worked out. */
struct timectx {
  int is_v9;          /**< NetFlow v9: uptime and export time are given */
  uint32_t uptime_ms; /**< sysUpTime of the v9 header */
  int64_t export_ms;  /**< export time, in ms */
  int has_sysinit;    /**< IPFIX: the exporter told its start time */
  uint64_t sysinit;
};

/** getopt_long () value of --log-sequence-gaps, which has no short option. */
#define OPT_LOG_SEQUENCE_GAPS 256

/** Set by the signal handlers: stop the loop. */
static volatile sig_atomic_t stop_requested;

/** @brief Allocate memory or exit. */
static void *
xmalloc (size_t n) {
  void *p = malloc (n ? n : 1);
  if (p == NULL) {
    fprintf (stderr, "softflowd_collector: out of memory\n");
    exit (1);
  }
  return p;
}

/** @brief Reallocate memory or exit. */
static void *
xrealloc (void *old, size_t n) {
  void *p = realloc (old, n ? n : 1);
  if (p == NULL) {
    fprintf (stderr, "softflowd_collector: out of memory\n");
    exit (1);
  }
  return p;
}

/** @brief Duplicate a string or exit. */
static char *
xstrdup (const char *s) {
  size_t n = strlen (s) + 1;
  return memcpy (xmalloc (n), s, n);
}

/** @brief Read a big-endian 16 bit number. */
static uint16_t
be16 (const uint8_t *p) {
  return (uint16_t) ((p[0] << 8) | p[1]);
}

/** @brief Read a big-endian 32 bit number. */
static uint32_t
be32 (const uint8_t *p) {
  return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | p[3];
}

/** @brief Read a big-endian 64 bit number. */
static uint64_t
be64 (const uint8_t *p) {
  return ((uint64_t) be32 (p) << 32) | be32 (p + 4);
}

/** @brief Read a big-endian number of up to 8 octets. */
static uint64_t
be_n (const uint8_t *p, size_t n) {
  uint64_t v = 0;
  size_t i;
  for (i = 0; i < n; i++)
    v = (v << 8) | p[i];
  return v;
}

/**
 * @brief Make the text of an IPv4 address.
 * @param b The four octets.
 * @param out At least 16 characters.
 */
static void
format_ipv4 (const uint8_t *b, char *out) {
  snprintf (out, 16, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

/**
 * @brief Make the text of an IPv6 address as Python's ipaddress module does
 *   (up to Python 3.12): the longest run of zero groups of two or more is
 *   "::" (the first one when they are equally long), and an IPv4 address that
 *   is mapped is not shown in dotted form.
 * @param b The sixteen octets.
 * @param out At least 40 characters.
 */
static void
format_ipv6 (const uint8_t *b, char *out) {
  unsigned groups[8];
  int i, start = -1, len = 0, best_start = -1, best_len = 0;
  char *o = out;

  for (i = 0; i < 8; i++)
    groups[i] = (unsigned) ((b[2 * i] << 8) | b[2 * i + 1]);
  for (i = 0; i < 8; i++) {
    if (groups[i] == 0) {
      len++;
      if (start == -1)
        start = i;
      if (len > best_len) {
        best_start = start;
        best_len = len;
      }
    } else {
      len = 0;
      start = -1;
    }
  }
  if (best_len <= 1)
    best_start = -1;
  for (i = 0; i < 8; i++) {
    if (best_start >= 0 && i >= best_start && i < best_start + best_len) {
      if (i == best_start) {
        if (i == 0)
          *o++ = ':';
        *o++ = ':';
      }
      continue;
    }
    o += sprintf (o, "%x", groups[i]);
    if (i != 7)
      *o++ = ':';
  }
  *o = '\0';
}

/* ------------------------------------------------------------------------
 * Flows
 * ------------------------------------------------------------------------ */

/** @brief Free what a flow owns. */
static void
flow_clear (struct flow *f) {
  size_t i;
  for (i = 0; i < f->nextra; i++)
    free (f->extra[i].val);
  free (f->extra);
  f->extra = NULL;
  f->nextra = f->capextra = 0;
}

/** @brief Forget the flows of a datagram. */
static void
flows_clear (struct flows *fl) {
  size_t i;
  for (i = 0; i < fl->n; i++)
    flow_clear (&fl->v[i]);
  fl->n = 0;
}

/**
 * @brief Add or replace an extra name and value of a flow.
 * @param f The flow.
 * @param key The name.
 * @param val The value; the flow owns it afterwards.
 */
static void
flow_set_extra (struct flow *f, const char *key, char *val) {
  size_t i;
  for (i = 0; i < f->nextra; i++) {
    if (strcmp (f->extra[i].key, key) == 0) {
      free (f->extra[i].val);
      f->extra[i].val = val;
      return;
    }
  }
  if (f->nextra == f->capextra) {
    f->capextra = f->capextra ? f->capextra * 2 : 4;
    f->extra = xrealloc (f->extra, f->capextra * sizeof (*f->extra));
  }
  snprintf (f->extra[f->nextra].key, sizeof (f->extra[f->nextra].key), "%s", key);
  f->extra[f->nextra].val = val;
  f->nextra++;
}

/** @brief Add an extra with a number as the value. */
static void
flow_set_extra_u64 (struct flow *f, const char *key, uint64_t v) {
  char buf[24];
  snprintf (buf, sizeof (buf), "%llu", (unsigned long long) v);
  flow_set_extra (f, key, xstrdup (buf));
}

/**
 * @brief Make the text of a raw field value: a number of up to 8 octets in
 *   decimal, longer values in hex.
 */
static char *
raw_value (const uint8_t *p, size_t len) {
  char *s;
  size_t i;
  if (len <= 8) {
    char buf[24];
    snprintf (buf, sizeof (buf), "%llu", (unsigned long long) be_n (p, len));
    return xstrdup (buf);
  }
  s = xmalloc (len * 2 + 1);
  for (i = 0; i < len; i++)
    sprintf (s + 2 * i, "%02x", p[i]);
  return s;
}

/** @brief Add a flow to the list and return it, cleared. */
static struct flow *
flows_add (struct flows *fl) {
  struct flow *f;
  if (fl->n == fl->cap) {
    fl->cap = fl->cap ? fl->cap * 2 : 32;
    fl->v = xrealloc (fl->v, fl->cap * sizeof (*fl->v));
  }
  f = &fl->v[fl->n++];
  memset (f, 0, sizeof (*f));
  return f;
}

/** @brief Tell whether a time (in ms) can be printed. */
static int
ms_printable (int64_t ms) {
  return ms >= MS_MIN && ms <= MS_MAX;
}

/** @brief Set a start or end time from an unsigned number of ms. */
static void
set_time_u64 (int *has, int64_t *dst, uint64_t v) {
  if (v <= (uint64_t) MS_MAX) {
    *has = 1;
    *dst = (int64_t) v;
  } else {
    *has = 0;
  }
}

/** @brief Set a start or end time from a signed number of ms. */
static void
set_time_i64 (int *has, int64_t *dst, int64_t v) {
  if (ms_printable (v)) {
    *has = 1;
    *dst = v;
  } else {
    *has = 0;
  }
}

/* ------------------------------------------------------------------------
 * The decoder
 * ------------------------------------------------------------------------ */

/** @brief Forget the notes of the last datagram. */
static void
notes_clear (struct decoder *d) {
  size_t i;
  for (i = 0; i < d->nnotes; i++)
    free (d->notes[i]);
  d->nnotes = 0;
}

/** @brief Add the reason why a datagram or a data set was dropped. */
static void
note (struct decoder *d, const char *fmt, ...) __attribute__ ((format (printf, 2, 3)));

static void
note (struct decoder *d, const char *fmt, ...) {
  char buf[160];
  va_list ap;
  va_start (ap, fmt);
  vsnprintf (buf, sizeof (buf), fmt, ap);
  va_end (ap);
  if (d->nnotes == d->capnotes) {
    d->capnotes = d->capnotes ? d->capnotes * 2 : 8;
    d->notes = xrealloc (d->notes, d->capnotes * sizeof (*d->notes));
  }
  d->notes[d->nnotes++] = xstrdup (buf);
}

/** @brief Find the template of an exporter, or NULL. */
static struct tmpl *
tmpl_find (struct decoder *d, int version, const char *exporter, uint32_t domain, uint16_t id) {
  size_t i;
  for (i = 0; i < d->ntmpls; i++) {
    struct tmpl *t = &d->tmpls[i];
    if (t->version == version && t->domain == domain && t->id == id && strcmp (t->exporter, exporter) == 0)
      return t;
  }
  return NULL;
}

/**
 * @brief Remember a template, replacing the one of the same key.
 * @param fields The fields; the decoder owns them afterwards.
 */
static void
tmpl_store (struct decoder *d, int version, const char *exporter, uint32_t domain, uint16_t id, int options, struct spec *fields, size_t nfields) {
  struct tmpl *t = tmpl_find (d, version, exporter, domain, id);
  if (t != NULL) {
    free (t->fields);
  } else {
    if (d->ntmpls == d->captmpls) {
      d->captmpls = d->captmpls ? d->captmpls * 2 : 16;
      d->tmpls = xrealloc (d->tmpls, d->captmpls * sizeof (*d->tmpls));
    }
    t = &d->tmpls[d->ntmpls++];
    t->version = version;
    snprintf (t->exporter, sizeof (t->exporter), "%s", exporter);
    t->domain = domain;
    t->id = id;
  }
  t->options = options;
  t->fields = fields;
  t->nfields = nfields;
}

/** @brief Find systemInitTimeMilliseconds of an exporter, or NULL. */
static struct sysinit *
sysinit_find (struct decoder *d, const char *exporter, uint32_t domain) {
  size_t i;
  for (i = 0; i < d->nsysinits; i++) {
    struct sysinit *s = &d->sysinits[i];
    if (s->domain == domain && strcmp (s->exporter, exporter) == 0)
      return s;
  }
  return NULL;
}

/** @brief Remember systemInitTimeMilliseconds of an exporter. */
static void
sysinit_store (struct decoder *d, const char *exporter, uint32_t domain, uint64_t value) {
  struct sysinit *s = sysinit_find (d, exporter, domain);
  if (s == NULL) {
    if (d->nsysinits == d->capsysinits) {
      d->capsysinits = d->capsysinits ? d->capsysinits * 2 : 4;
      d->sysinits = xrealloc (d->sysinits, d->capsysinits * sizeof (*d->sysinits));
    }
    s = &d->sysinits[d->nsysinits++];
    snprintf (s->exporter, sizeof (s->exporter), "%s", exporter);
    s->domain = domain;
  }
  s->value = value;
}

/**
 * @brief Decode NetFlow v1 and v5 datagrams, which have a header of a fixed
 *   length and records of 48 octets.
 * @return 0 for success, 1 when the datagram is dropped (the note says why).
 */
static int
decode_fixed (struct decoder *d, const uint8_t *data, size_t len, int version, struct flows *out) {
  size_t hdr_len = version == 1 ? 16 : 24;
  size_t count = be16 (data + 2);
  uint32_t uptime = be32 (data + 4), secs = be32 (data + 8), nsecs = be32 (data + 12);
  size_t need = hdr_len + count * 48, i;
  int64_t base;

  if (len < need) {
    note (d, "Short Netflow v.%d packet: %zu < %zu", version, len, need);
    return 1;
  }
  d->has_header = 1;
  d->version = version;
  d->has_seq = version == 5;
  d->seq = version == 5 ? be32 (data + 16) : 0;
  base = (int64_t) secs * 1000 + nsecs / 1000000;
  for (i = 0; i < count; i++) {
    const uint8_t *rec = data + hdr_len + i * 48;
    struct flow *f = flows_add (out);
    uint32_t first = be32 (rec + 24), last = be32 (rec + 28);

    format_ipv4 (rec, f->sa);
    format_ipv4 (rec + 4, f->da);
    f->sp = be16 (rec + 32);
    f->dp = be16 (rec + 34);
    f->ipkt = be32 (rec + 16);
    f->ibyt = be32 (rec + 20);
    f->in = be16 (rec + 12);
    f->out = be16 (rec + 14);
    if (version == 1) {
      f->pr = rec[38];
      f->stos = rec[39];
      f->flg = rec[40];
    } else {
      f->flg = rec[37];
      f->pr = rec[38];
      f->stos = rec[39];
      flow_set_extra_u64 (f, "src_as", be16 (rec + 40));
      flow_set_extra_u64 (f, "dst_as", be16 (rec + 42));
      flow_set_extra_u64 (f, "src_mask", rec[44]);
      flow_set_extra_u64 (f, "dst_mask", rec[45]);
    }
    {
      char nh[16];
      format_ipv4 (rec + 8, nh);
      flow_set_extra (f, "nexthop", xstrdup (nh));
    }
    set_time_i64 (&f->has_first_ms, &f->first_ms, base - (int64_t) (uint32_t) (uptime - first));
    set_time_i64 (&f->has_last_ms, &f->last_ms, base - (int64_t) (uint32_t) (uptime - last));
    f->has_first_up = f->has_last_up = 1;
    f->first_up = first;
    f->last_up = last;
  }
  return 0;
}

/**
 * @brief The name in the x column of an enterprise element.
 *
 * The reverse direction of a biflow (RFC 5103) is rpkt, rbyt, rflg, rtos or
 * r<number>; other elements are e<enterprise number>.<number>.
 */
static void
enterprise_key (char *key, size_t size, uint32_t pen, uint16_t type) {
  if (pen != PEN_REVERSE)
    snprintf (key, size, "e%lu.%u", (unsigned long) pen, type);
  else if (type == T_PACKETS)
    snprintf (key, size, "rpkt");
  else if (type == T_OCTETS)
    snprintf (key, size, "rbyt");
  else if (type == T_TCP_FLAGS)
    snprintf (key, size, "rflg");
  else if (type == T_TOS)
    snprintf (key, size, "rtos");
  else
    snprintf (key, size, "r%u", type);
}

/**
 * @brief Make a flow from the fields of a v9 or IPFIX data record.
 * @param rec The fields.
 * @param n The number of fields.
 * @param tc How the times are worked out.
 * @param f The flow, cleared.
 */
static void
flow_from_fields (const struct collector_field *rec, size_t n, const struct timectx *tc, struct flow *f) {
  size_t i;
  int have_icmp = 0, have_first = 0, have_last = 0;
  uint64_t icmp = 0, first = 0, last = 0;

  snprintf (f->sa, sizeof (f->sa), "0.0.0.0");
  snprintf (f->da, sizeof (f->da), "0.0.0.0");
  for (i = 0; i < n; i++) {
    uint16_t t = rec[i].type;
    const uint8_t *p = rec[i].p;
    size_t len = rec[i].len;
    char key[24];

    /* An enterprise element is not the IANA one with the same number. */
    if (rec[i].pen != 0) {
      enterprise_key (key, sizeof (key), rec[i].pen, t);
      flow_set_extra (f, key, raw_value (p, len));
    } else if ((t == T_SRC4 || t == T_DST4) && len == 4) {
      format_ipv4 (p, t == T_SRC4 ? f->sa : f->da);
    } else if ((t == T_SRC6 || t == T_DST6) && len == 16) {
      format_ipv6 (p, t == T_SRC6 ? f->sa : f->da);
    } else if (len <= 8 && (t == T_SPORT || t == T_DPORT || t == T_PROTO || t == T_TCP_FLAGS || t == T_TOS || t == T_PACKETS || t == T_OCTETS || t == T_INPUT || t == T_OUTPUT)) {
      uint64_t v = be_n (p, len);
      switch (t) {
        case T_SPORT:
          f->sp = v;
          break;
        case T_DPORT:
          f->dp = v;
          break;
        case T_PROTO:
          f->pr = v;
          break;
        case T_TCP_FLAGS:
          f->flg = v;
          break;
        case T_TOS:
          f->stos = v;
          break;
        case T_PACKETS:
          f->ipkt = v;
          break;
        case T_OCTETS:
          f->ibyt = v;
          break;
        case T_INPUT:
          f->in = v;
          break;
        default:
          f->out = v;
          break;
      }
    } else if ((t == T_ICMP4 || t == T_ICMP6) && len == 2) {
      have_icmp = 1;
      icmp = be16 (p);
    } else if (t == T_FIRST && len == 4) {
      have_first = 1;
      first = be32 (p);
    } else if (t == T_LAST && len == 4) {
      have_last = 1;
      last = be32 (p);
    } else if (t == T_FLOW_START_MS && len == 8) {
      set_time_u64 (&f->has_first_ms, &f->first_ms, be64 (p));
    } else if (t == T_FLOW_END_MS && len == 8) {
      set_time_u64 (&f->has_last_ms, &f->last_ms, be64 (p));
    } else {
      snprintf (key, sizeof (key), "t%u", t);
      flow_set_extra (f, key, raw_value (p, len));
    }
  }
  if (have_icmp && (f->pr == IPPROTO_ICMP_NO || f->pr == IPPROTO_ICMPV6_NO))
    f->dp = icmp; /* nfdump shows type * 256 + code here */
  else if (have_icmp)
    flow_set_extra_u64 (f, "icmp", icmp);
  for (i = 0; i < 2; i++) {
    int have = i == 0 ? have_first : have_last;
    uint64_t rel = i == 0 ? first : last;
    int *has = i == 0 ? &f->has_first_ms : &f->has_last_ms;
    int64_t *dst = i == 0 ? &f->first_ms : &f->last_ms;

    if (!have)
      continue;
    if (tc->has_sysinit) {
      if (tc->sysinit > (uint64_t) INT64_MAX - rel)
        *has = 0;
      else
        set_time_i64 (has, dst, (int64_t) (tc->sysinit + rel));
    } else if (tc->is_v9) {
      set_time_i64 (has, dst, tc->export_ms - (int64_t) (uint32_t) (tc->uptime_ms - (uint32_t) rel));
    } else {
      *has = 0;
      flow_set_extra_u64 (f, i == 0 ? "up_first" : "up_last", rel);
    }
  }
  f->has_first_up = have_first;
  f->has_last_up = have_last;
  f->first_up = first;
  f->last_up = last;
}

/**
 * @brief Split a data set into records and call back for each.
 *
 * A record may be cut by the end of the set (the field is then short); a
 * variable length that cannot be read is an error.
 * @param body The data set without its header.
 * @param blen Its length.
 * @param t The template of the data set.
 * @param is_options For IPFIX: the records are those of an options template.
 * @param d The decoder.
 * @param exporter The exporter.
 * @param domain The observation domain.
 * @param tc How the times of a flow are worked out.
 * @param out Where the flows go.
 * @return 0 for success, -1 when the data set is malformed.
 */
static int
decode_records (struct decoder *d, const uint8_t *body, size_t blen, const struct tmpl *t, int is_options, const char *exporter, uint32_t domain, struct timectx tc, struct flows *out) {
  size_t fixed = 0, off = 0, i;
  size_t variable = 0; /* at least one octet each in a record */
  int rc = 0;
  struct collector_field *rec;

  for (i = 0; i < t->nfields; i++) {
    if (t->fields[i].len == VARIABLE_LEN)
      variable++;
    else
      fixed += t->fields[i].len;
  }
  rec = xmalloc (t->nfields * sizeof (*rec));
  /* What is left and is shorter than any record is padding. */
  while (off + fixed + variable <= blen && (fixed || variable)) {
    for (i = 0; i < t->nfields; i++) {
      size_t flen = t->fields[i].len;
      if (flen == VARIABLE_LEN) {
        if (off >= blen) {
          rc = -1;
          goto done;
        }
        flen = body[off];
        off++;
        if (flen == 255) {
          if (off + 2 > blen) {
            rc = -1;
            goto done;
          }
          flen = be16 (body + off);
          off += 2;
        }
      }
      rec[i].type = t->fields[i].type;
      rec[i].pen = t->fields[i].pen;
      if (off > blen || flen > blen - off) {
        rc = -1; /* the record passes the end of its set */
        goto done;
      }
      rec[i].p = body + off;
      rec[i].len = flen;
      off += flen;
    }
    d->records++;
    if (is_options) {
      for (i = 0; i < t->nfields; i++)
        if (rec[i].pen == 0 && rec[i].type == T_SYSTEM_INIT_MS && rec[i].len == 8)
          sysinit_store (d, exporter, domain, be64 (rec[i].p));
    } else {
      if (!tc.is_v9 && d->record_fn != NULL)
        d->record_fn (d->record_ctx, d->export_time, rec, t->nfields);
      if (!tc.is_v9) {
        struct sysinit *s = sysinit_find (d, exporter, domain);
        tc.has_sysinit = s != NULL;
        tc.sysinit = s != NULL ? s->value : 0;
      }
      flow_from_fields (rec, t->nfields, &tc, flows_add (out));
    }
  }
done:
  free (rec);
  return rc;
}

/**
 * @brief Read the templates of a NetFlow v9 template flowset.
 * @return 0 for success, -1 when the flowset is malformed.
 */
static int
decode_v9_templates (struct decoder *d, const uint8_t *body, size_t blen, const char *exporter, uint32_t domain, int options) {
  size_t off = 0;
  while (off + 4 <= blen) {
    uint16_t tid;
    size_t nspecs, i, scope_len = 0, opt_len = 0;
    struct spec *specs;

    if (options) {
      if (off + 6 > blen)
        return -1;
      tid = be16 (body + off);
      scope_len = be16 (body + off + 2);
      opt_len = be16 (body + off + 4);
      off += 6;
      nspecs = (scope_len + opt_len) / 4;
    } else {
      tid = be16 (body + off);
      nspecs = be16 (body + off + 2);
      off += 4;
    }
    for (i = 0; i < nspecs; i++)
      if (off + 4 * i + 4 > blen)
        return -1;
    specs = xmalloc (nspecs * sizeof (*specs));
    for (i = 0; i < nspecs; i++) {
      specs[i].type = be16 (body + off + 4 * i);
      specs[i].pen = 0; /* NetFlow v9 has no enterprise elements */
      specs[i].len = be16 (body + off + 4 * i + 2);
    }
    if (options) {
      off += scope_len + opt_len;
    } else {
      off += 4 * nspecs;
    }
    tmpl_store (d, 9, exporter, domain, tid, options, specs, nspecs);
    if (options && off % 4 == 2)
      off += 2; /* trailing padding of the options template set */
  }
  return 0;
}

/**
 * @brief Decode a NetFlow v9 datagram.
 * @return 0 for success, -1 when it is malformed.
 */
static int
decode_v9 (struct decoder *d, const uint8_t *data, size_t len, const char *exporter, struct flows *out) {
  uint32_t uptime, secs, domain;
  size_t off = 20;
  struct timectx tc;

  if (len < 20)
    return -1;
  uptime = be32 (data + 4);
  secs = be32 (data + 8);
  domain = be32 (data + 16);
  d->has_header = 1;
  d->version = 9;
  d->has_seq = 1;
  d->seq = be32 (data + 12);
  memset (&tc, 0, sizeof (tc));
  tc.is_v9 = 1;
  tc.uptime_ms = uptime;
  tc.export_ms = (int64_t) secs * 1000;
  /* Flowset lengths are taken as declared; they need not be multiples of 4. */
  while (off + 4 <= len) {
    uint16_t fsid = be16 (data + off), flen = be16 (data + off + 2);
    const uint8_t *body;
    size_t blen;

    if (flen < 4)
      break;
    if (off + flen > len)
      return -1;
    body = data + off + 4;
    blen = (size_t) flen - 4;
    if (fsid == 0 || fsid == 1) {
      if (decode_v9_templates (d, body, blen, exporter, domain, fsid == 1) != 0)
        return -1;
    } else if (fsid >= 256) {
      struct tmpl *t = tmpl_find (d, 9, exporter, domain, fsid);
      if (t == NULL) {
        note (d, "No template %u (v.9, domain %u): data set dropped", fsid, domain);
      } else if (!t->options) {
        if (decode_records (d, body, blen, t, 0, exporter, domain, tc, out) != 0)
          return -1;
      }
    }
    off += flen;
  }
  return 0;
}

/**
 * @brief Read the templates of an IPFIX template set.
 * @return 0 for success, -1 when the set is malformed.
 */
static int
decode_ipfix_templates (struct decoder *d, const uint8_t *body, size_t blen, const char *exporter, uint32_t domain, int options) {
  size_t off = 0;
  while (off + 4 <= blen) {
    uint16_t tid = be16 (body + off);
    size_t nfields = be16 (body + off + 2), i;
    struct spec *specs;

    off += 4;
    /* A Template Withdrawal has no field. It is ignored: only UDP is
     * received (RFC 7011 section 8.4). */
    if (nfields == 0)
      continue;
    if (options)
      off += 2; /* the number of scope fields; they are ordinary fields */
    specs = xmalloc (nfields * sizeof (*specs));
    for (i = 0; i < nfields; i++) {
      uint16_t ie;
      if (off + 4 > blen) {
        free (specs);
        return -1;
      }
      ie = be16 (body + off);
      specs[i].len = be16 (body + off + 2);
      off += 4;
      specs[i].pen = 0;
      if (ie & 0x8000) {
        if (off + 4 > blen) {
          free (specs);
          return -1;
        }
        specs[i].pen = be32 (body + off);
        off += 4;
      }
      specs[i].type = ie & 0x7FFF;
    }
    tmpl_store (d, 10, exporter, domain, tid, options, specs, nfields);
  }
  return 0;
}

/**
 * @brief Decode an IPFIX datagram.
 * @return 0 for success, -1 when it is malformed.
 */
static int
decode_ipfix (struct decoder *d, const uint8_t *data, size_t len, const char *address, struct flows *out) {
  /* An IPFIX Template belongs to its Transport Session, which over UDP
   * includes the source port (RFC 7011 section 8): key the templates by it. */
  char exporter[ADDR_LEN];
  size_t length = be16 (data + 2), off = 16;
  uint32_t export_time = be32 (data + 4), domain = be32 (data + 12);
  struct timectx tc;

  d->has_header = 1;
  d->version = 10;
  d->has_seq = 1;
  d->seq = be32 (data + 8);
  /* A message whose lengths do not agree is discarded as a whole (RFC 7011
   * section 9.1). */
  if (length < 16 || length > len)
    return -1;
  snprintf (exporter, sizeof (exporter), "%.50s %u", address, d->port);
  memset (&tc, 0, sizeof (tc));
  tc.export_ms = (int64_t) export_time * 1000;
  while (off + 4 <= length) {
    uint16_t sid = be16 (data + off), slen = be16 (data + off + 2);
    const uint8_t *body;
    size_t blen;

    if (slen < 4 || off + slen > length)
      return -1;
    body = data + off + 4;
    blen = (size_t) slen - 4;
    if (sid == 2 || sid == 3) {
      if (decode_ipfix_templates (d, body, blen, exporter, domain, sid == 3) != 0)
        return -1;
    } else if (sid >= 256) {
      struct tmpl *t = tmpl_find (d, 10, exporter, domain, sid);
      if (t == NULL) {
        note (d, "No template %u (v.10, domain %u): data set dropped", sid, domain);
        d->records_unknown = 1;
      } else if (decode_records (d, body, blen, t, t->options, exporter, domain, tc, out) != 0) {
        return -1;
      }
    }
    off += slen;
  }
  return 0;
}

/**
 * @brief Decode one datagram.
 * @param d The decoder.
 * @param data The datagram.
 * @param len Its length.
 * @param exporter The address that sent it, as text.
 * @param out The flows (cleared first). It is empty when the datagram is
 *   dropped; d->notes says why, and d->has_header is 0.
 */
static void
decoder_feed (struct decoder *d, const uint8_t *data, size_t len, const char *exporter, struct flows *out) {
  int version, rc;

  notes_clear (d);
  flows_clear (out);
  d->has_header = 0;
  d->records = 0;
  d->records_unknown = 0;
  if (len < 16) { /* shorter than the header of any version */
    note (d, "Short packet received: %zu < 16", len);
    return;
  }
  version = be16 (data);
  switch (version) {
    case 1:
    case 5:
      rc = decode_fixed (d, data, len, version, out);
      break;
    case 9:
      rc = decode_v9 (d, data, len, exporter, out);
      break;
    case 10:
      rc = decode_ipfix (d, data, len, exporter, out);
      break;
    default:
      note (d, "Unsupported netflow version %d", version);
      rc = 1;
      break;
  }
  if (rc == -1)
    note (d, "Malformed NetFlow v.%d packet", version);
  if (rc != 0) {
    flows_clear (out);
    d->has_header = 0;
  }
}

/* ------------------------------------------------------------------------
 * Output
 * ------------------------------------------------------------------------ */

/** @brief Divide, rounding down. */
static int64_t
floor_div (int64_t a, int64_t b) {
  int64_t q = a / b;
  if ((a % b != 0) && ((a < 0) != (b < 0)))
    q--;
  return q;
}

/**
 * @brief Make the UTC date and time of a time in ms: "2026-11-29 12:00:00.123".
 * @param out At least 64 characters.
 */
static void
format_utc (int64_t ms, char *out) {
  int64_t secs = floor_div (ms, 1000), days = floor_div (secs, 86400);
  int64_t rem = secs - days * 86400, z, era, doe, yoe, y, doy, mp, d, m;

  /* Civil date from the days since 1970-01-01 (H. Hinnant's algorithm). */
  z = days + 719468;
  era = floor_div (z, 146097);
  doe = z - era * 146097;
  yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  y = yoe + era * 400;
  doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  mp = (5 * doy + 2) / 153;
  d = doy - (153 * mp + 2) / 5 + 1;
  m = mp < 10 ? mp + 3 : mp - 9;
  if (m <= 2)
    y++;
  snprintf (out, 64, "%04d-%02d-%02d %02d:%02d:%02d.%03d", (int) y, (int) m, (int) d, (int) (rem / 3600), (int) (rem % 3600 / 60), (int) (rem % 60), (int) (ms - secs * 1000));
}

/** @brief Compare two extras by name. */
static int
kv_cmp (const void *a, const void *b) {
  return strcmp (((const struct kv *) a)->key, ((const struct kv *) b)->key);
}

/** @brief Print a flow as a line of CSV. */
static void
print_csv_row (FILE *fp, struct flow *f) {
  char ts[64], te[64], td[40];
  size_t i;

  if (f->has_first_ms)
    format_utc (f->first_ms, ts);
  else
    snprintf (ts, sizeof (ts), "-");
  if (f->has_last_ms)
    format_utc (f->last_ms, te);
  else
    snprintf (te, sizeof (te), "-");
  if (f->has_first_ms && f->has_last_ms) {
    int64_t diff = f->last_ms - f->first_ms;
    uint64_t a = diff < 0 ? (uint64_t) 0 - (uint64_t) diff : (uint64_t) diff;
    snprintf (td, sizeof (td), "%s%llu.%03llu", diff < 0 ? "-" : "", (unsigned long long) (a / 1000), (unsigned long long) (a % 1000));
  } else {
    snprintf (td, sizeof (td), "-");
  }
  fprintf (fp, "%s,%s,%s,%s,%s,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,", ts, te, td, f->sa, f->da, (unsigned long long) f->sp, (unsigned long long) f->dp, (unsigned long long) f->pr, (unsigned long long) f->flg, (unsigned long long) f->stos, (unsigned long long) f->ipkt, (unsigned long long) f->ibyt, (unsigned long long) f->in, (unsigned long long) f->out);
  if (f->nextra == 0) {
    fputs ("-\n", fp);
    return;
  }
  qsort (f->extra, f->nextra, sizeof (*f->extra), kv_cmp);
  for (i = 0; i < f->nextra; i++)
    fprintf (fp, "%s%s=%s", i ? ";" : "", f->extra[i].key, f->extra[i].val);
  fputc ('\n', fp);
}

/**
 * @brief Make the text of a time in ms as collector.pl does: 1y2w3d4h5m6s.789.
 *
 * The milliseconds and the seconds are always there; a larger unit only when
 * it is not zero. (collector.pl printed the years from the weeks; here they
 * are the years.)
 * @param out At least 64 characters.
 */
static void
format_uptime (uint64_t ms, char *out) {
  static const struct {
    char unit;
    unsigned size;
  } units[] = {{'m', 60}, {'h', 24}, {'d', 7}, {'w', 52}};
  char parts[8][24];
  unsigned long long t = ms / 1000;
  size_t i, n = 0;
  char *o = out;

  snprintf (parts[n++], sizeof (parts[0]), "%llus.%03llu", t % 60, (unsigned long long) (ms % 1000));
  t /= 60;
  for (i = 0; i < 4; i++) {
    unsigned long long part = t % units[i].size;
    if (part)
      snprintf (parts[n++], sizeof (parts[0]), "%llu%c", part, units[i].unit);
    t /= units[i].size;
  }
  if (t)
    snprintf (parts[n++], sizeof (parts[0]), "%lluy", t);
  while (n > 0)
    o += sprintf (o, "%s", parts[--n]);
}

/** @brief Make the local time of now as collector.pl puts it before a line. */
static void
format_stamp (char *out, size_t size) {
  time_t now = time (NULL);
  struct tm tm;
  if (localtime_r (&now, &tm) == NULL || strftime (out, size, "%Y-%m-%dT%H:%M:%S", &tm) == 0)
    snprintf (out, size, "-");
}

/**
 * @brief Make the text of the start or the end of a flow for -t: the uptime as
 *   collector.pl prints it, the local time when the exporter sends absolute
 *   times, "-" without a time.
 * @param out At least 64 characters.
 */
static void
format_text_time (int has_up, uint64_t up, int has_ms, int64_t ms, char *out) {
  time_t secs;
  struct tm tm;
  char buf[40];

  if (has_up) {
    format_uptime (up, out);
    return;
  }
  if (!has_ms) {
    snprintf (out, 64, "-");
    return;
  }
  secs = (time_t) floor_div (ms, 1000);
  if (localtime_r (&secs, &tm) == NULL || strftime (buf, sizeof (buf), "%Y-%m-%dT%H:%M:%S", &tm) == 0) {
    snprintf (out, 64, "-");
    return;
  }
  snprintf (out, 64, "%s.%03lld", buf, (long long) (ms - floor_div (ms, 1000) * 1000));
}

/** @brief Print an address and a port: "[addr]:port" for IPv6. */
static void
format_endpoint (const char *addr, uint64_t port, char *out, size_t size) {
  snprintf (out, size, strchr (addr, ':') != NULL ? "[%s]:%llu" : "%s:%llu", addr, (unsigned long long) port);
}

/**
 * @brief Report a gap in the sequence numbers (RFC 7011 section 9).
 *
 * The number expected next depends on the version: IPFIX counts Data Records,
 * NetFlow v5 counts flows and NetFlow v9 counts datagrams. Nothing is expected
 * after an IPFIX message whose records could not all be counted.
 *
 * @param d The decoder, after decoder_feed () of this datagram.
 * @param data The datagram.
 * @param exporter The exporter.
 * @param port Its source port: each Transport Session has its own numbers.
 */
static void
check_sequence (struct decoder *d, const uint8_t *data, const char *exporter, uint16_t port) {
  struct seqstate *st = NULL;
  uint32_t domain, step;
  size_t i;

  d->gap[0] = '\0';
  if (!d->has_header || !d->has_seq)
    return;
  if (d->version == 10) {
    domain = be32 (data + 12);
    step = d->records;
  } else if (d->version == 9) {
    domain = be32 (data + 16);
    step = 1;
  } else {
    domain = be16 (data + 20); /* engine type and engine ID */
    step = be16 (data + 2);
  }
  for (i = 0; i < d->nseqs; i++) {
    struct seqstate *s = &d->seqs[i];
    if (s->port == port && s->domain == domain && s->version == d->version && strcmp (s->exporter, exporter) == 0) {
      st = s;
      break;
    }
  }
  if (st != NULL && st->next != d->seq)
    snprintf (d->gap, sizeof (d->gap), "Sequence gap (v.%d, %s port %u, domain %u): expected %u, got %u", d->version, exporter, port, domain, st->next, d->seq);
  if (d->version == 10 && d->records_unknown) {
    if (st != NULL)
      *st = d->seqs[--d->nseqs];
    return;
  }
  if (st == NULL) {
    if (d->nseqs == d->capseqs) {
      d->capseqs = d->capseqs ? d->capseqs * 2 : 8;
      d->seqs = xrealloc (d->seqs, d->capseqs * sizeof (*d->seqs));
    }
    st = &d->seqs[d->nseqs++];
    snprintf (st->exporter, sizeof (st->exporter), "%s", exporter);
    st->port = port;
    st->domain = domain;
    st->version = d->version;
  }
  st->next = d->seq + step; /* modulo 2^32 */
}

/**
 * @brief Print a decoded datagram as the lines of collector.pl: its problems
 *   to the error output, then a HEADER line and a line for each flow.
 */
static void
print_text (struct decoder *d, struct flows *fl, const char *exporter) {
  char stamp[40], start[64], finish[64], src[80], dst[80];
  size_t i;

  for (i = 0; i < d->nnotes; i++) {
    format_stamp (stamp, sizeof (stamp));
    fprintf (stderr, "%s %s\n", stamp, d->notes[i]);
  }
  if (!d->has_header)
    return;
  format_stamp (stamp, sizeof (stamp));
  printf ("%s HEADER v.%d (%zu flow%s)", stamp, d->version, fl->n, fl->n == 1 ? "" : "s");
  if (d->has_seq)
    printf (" seq %u", d->seq);
  putchar ('\n');
  for (i = 0; i < fl->n; i++) {
    struct flow *f = &fl->v[i];
    format_stamp (stamp, sizeof (stamp));
    format_text_time (f->has_first_up, f->first_up, f->has_first_ms, f->first_ms, start);
    format_text_time (f->has_last_up, f->last_up, f->has_last_ms, f->last_ms, finish);
    format_endpoint (f->sa, f->sp, src, sizeof (src));
    format_endpoint (f->da, f->dp, dst, sizeof (dst));
    printf ("%s from %s started %s finish %s proto %llu %s > %s %llu packets %llu octets\n", stamp, exporter, start, finish, (unsigned long long) f->pr, src, dst, (unsigned long long) f->ipkt, (unsigned long long) f->ibyt);
  }
}

/* ------------------------------------------------------------------------
 * The command line and the loop
 * ------------------------------------------------------------------------ */

/** @brief Print the command line usage. */
static void
usage (FILE *fp) {
  fprintf (fp,
           "Usage: softflowd_collector [-p port] [-b address] [-4 | -6] [-t]\n"
           "Print NetFlow v1, v5, v9 and IPFIX flows received on a UDP port (CSV with\n"
           "the column names of nfdump; with -t the lines of collector.pl).\n"
           "  -p, --port port      UDP port to listen on (default: 4739)\n"
           "  -b, --bind address   address to listen on (default: 127.0.0.1, or ::1 with -6)\n"
           "  -4, --ipv4           listen on IPv4 (the default)\n"
           "  -6, --ipv6           listen on IPv6\n"
           "  -t, --text           print the text lines of collector.pl instead of CSV\n"
           "                       (errors go to standard error)\n"
           "      --log-sequence-gaps  report gaps in the sequence numbers to standard\n"
           "                       error\n"
           "  -h, --help           show this help message and exit\n");
}

/** @brief The handler of SIGINT and SIGTERM: leave the loop. */
static void
on_signal (int sig) {
  (void) sig;
  stop_requested = 1;
}

struct decoder *
collector_decoder_new (collector_record_fn *fn, void *ctx) {
  struct decoder *d = xrealloc (NULL, sizeof (*d));

  memset (d, 0, sizeof (*d));
  d->record_fn = fn;
  d->record_ctx = ctx;
  return d;
}

const char *
collector_decoder_gap (const struct decoder *d) {
  return d->gap[0] != '\0' ? d->gap : NULL;
}

void
collector_decoder_set_context (struct decoder *d, void *ctx) {
  d->record_ctx = ctx;
}

const char *
collector_decoder_receive (struct decoder *d, const uint8_t *data, size_t len, const char *address, uint16_t port) {
  struct flows flows = { 0 };
  collector_record_fn *fn = d->record_fn;

  d->port = port;
  /* A message that turns out to be malformed is discarded as a whole (RFC 7011
   * section 9.1): decode it once before any record is handed over. */
  d->record_fn = NULL;
  decoder_feed (d, data, len, address, &flows);
  d->record_fn = fn;
  if (d->has_header && fn != NULL) {
    d->export_time = d->version == 10 ? be32 (data + 4) : 0;
    decoder_feed (d, data, len, address, &flows);
  }
  flows_clear (&flows);
  free (flows.v);
  d->gap[0] = '\0';
  if (d->has_header) {
    check_sequence (d, data, address, port);
    return NULL;
  }
  return d->nnotes > 0 ? d->notes[0] : "Malformed packet";
}

/**
 * @brief Run the collector.
 * @param argc The number of arguments.
 * @param argv The arguments.
 * @return The exit status.
 */
int
collector_main (int argc, char **argv) {
  static const struct option longopts[] = {
    {"port", required_argument, NULL, 'p'},
    {"bind", required_argument, NULL, 'b'},
    {"ipv4", no_argument, NULL, '4'},
    {"ipv6", no_argument, NULL, '6'},
    {"text", no_argument, NULL, 't'},
    {"help", no_argument, NULL, 'h'},
    {"log-sequence-gaps", no_argument, NULL, OPT_LOG_SEQUENCE_GAPS},
    {NULL, 0, NULL, 0}};
  const char *bind_arg = NULL;
  char port[16] = "4739", *end;
  int ipv4 = 0, ipv6 = 0, text = 0, c, fd, rcvbuf = 4 << 20;
  int log_gaps = 0;
  long portnum;
  struct addrinfo hints, *res;
  struct sigaction sa;
  struct decoder dec;
  struct flows flows;
  static uint8_t buf[MAX_DATAGRAM];

  while ((c = getopt_long (argc, argv, "p:b:46th", longopts, NULL)) != -1) {
    switch (c) {
      case 'p':
        portnum = strtol (optarg, &end, 10);
        if (*optarg == '\0' || *end != '\0' || portnum < 0 || portnum > 65535) {
          fprintf (stderr, "softflowd_collector: invalid port: '%s'\n", optarg);
          return 2;
        }
        snprintf (port, sizeof (port), "%ld", portnum);
        break;
      case 'b':
        bind_arg = optarg;
        break;
      case '4':
        ipv4 = 1;
        break;
      case '6':
        ipv6 = 1;
        break;
      case 't':
        text = 1;
        break;
      case OPT_LOG_SEQUENCE_GAPS:
        log_gaps = 1;
        break;
      case 'h':
        usage (stdout);
        return 0;
      default:
        usage (stderr);
        return 2;
    }
  }
  if (optind != argc) {
    usage (stderr);
    return 2;
  }
  if (ipv4 && ipv6) {
    fprintf (stderr, "softflowd_collector: The -4 and -6 are mutually exclusive\n");
    return 2;
  }
  if (bind_arg == NULL)
    bind_arg = ipv6 ? "::1" : "127.0.0.1";

  memset (&hints, 0, sizeof (hints));
  hints.ai_family = strchr (bind_arg, ':') != NULL ? AF_INET6 : AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  hints.ai_flags = AI_PASSIVE;
  if ((c = getaddrinfo (bind_arg, port, &hints, &res)) != 0) {
    fprintf (stderr, "softflowd_collector: %s: %s\n", bind_arg, gai_strerror (c));
    return 1;
  }
  if ((fd = socket (res->ai_family, res->ai_socktype, res->ai_protocol)) == -1) {
    fprintf (stderr, "softflowd_collector: socket: %s\n", strerror (errno));
    return 1;
  }
  (void) setsockopt (fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof (rcvbuf));
  /* Wake up twice a second, to see that a signal has asked to stop. */
  {
    struct timeval tv = {0, 500000};
    (void) setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof (tv));
  }
  if (bind (fd, res->ai_addr, res->ai_addrlen) == -1) {
    fprintf (stderr, "softflowd_collector: bind %s port %s: %s\n", bind_arg, port, strerror (errno));
    return 1;
  }
  freeaddrinfo (res);

  memset (&sa, 0, sizeof (sa));
  sa.sa_handler = on_signal; /* without SA_RESTART: recvfrom() is interrupted */
  sigemptyset (&sa.sa_mask);
  sigaction (SIGINT, &sa, NULL);
  sigaction (SIGTERM, &sa, NULL);

  memset (&dec, 0, sizeof (dec));
  memset (&flows, 0, sizeof (flows));
  if (!text) {
    puts (CSV_HEADER);
    fflush (stdout);
  }
  while (!stop_requested) {
    struct sockaddr_storage from;
    socklen_t fromlen = sizeof (from);
    char exporter[ADDR_LEN];
    ssize_t n = recvfrom (fd, buf, sizeof (buf), 0, (struct sockaddr *) &from, &fromlen);
    size_t i;

    if (n < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
        continue;
      fprintf (stderr, "softflowd_collector: recvfrom: %s\n", strerror (errno));
      return 1;
    }
    if (from.ss_family == AF_INET6)
      inet_ntop (AF_INET6, &((struct sockaddr_in6 *) &from)->sin6_addr, exporter, sizeof (exporter));
    else
      inet_ntop (AF_INET, &((struct sockaddr_in *) &from)->sin_addr, exporter, sizeof (exporter));
    dec.port = ntohs (from.ss_family == AF_INET6 ? ((struct sockaddr_in6 *) &from)->sin6_port : ((struct sockaddr_in *) &from)->sin_port);
    decoder_feed (&dec, buf, (size_t) n, exporter, &flows);
    if (log_gaps) {
      check_sequence (&dec, buf, exporter, dec.port);
      if (dec.gap[0] != '\0') {
        char stamp[40];
        format_stamp (stamp, sizeof (stamp));
        fprintf (stderr, "%s %s\n", stamp, dec.gap);
      }
    }
    if (text) {
      print_text (&dec, &flows, exporter);
    } else {
      /* Say why a datagram was discarded (RFC 7011 section 9.1). */
      if (!dec.has_header) {
        for (i = 0; i < dec.nnotes; i++) {
          char stamp[40];
          format_stamp (stamp, sizeof (stamp));
          fprintf (stderr, "%s %s\n", stamp, dec.notes[i]);
        }
      }
      for (i = 0; i < flows.n; i++)
        print_csv_row (stdout, &flows.v[i]);
    }
    fflush (stdout);
  }
  return 0;
}
