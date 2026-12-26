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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS    OR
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
 * @file export_common.c
 * @brief What the NetFlow v9 and IPFIX exporters share: the conversion of time to
 *   NTP, the flow direction, the template of a flow and the packing of flows
 *   into packets.
 */

#include <limits.h>
#include "export_common.h"
#include "ipfix.h"
#include "common.h"
#include "log.h"
#include "netflow.h"
#include "softflowd.h"

/**
 * @brief Fill field specifiers of a template from a field table (also used by
 * psamp.c).
 *
 * @param dst          Template field specifier array to fill.
 * @param index        Position in dst to start at; advanced by field_number.
 * @param src          Field table (host byte order).
 * @param field_number Number of fields to copy.
 * @return Sum of the lengths of the copied fields.
 */
int
ipfix_init_fields (struct IPFIX_FIELD_SPECIFIER *dst, u_int *index,
                   const struct IPFIX_FIELD_SPECIFIER *src,
                   u_int field_number) {
  int length = 0;
  u_int i;
  for (i = 0; i < field_number; i++) {
    dst[*index + i].ie = htons (src[i].ie);
    dst[*index + i].length = htons (src[i].length);
    length += src[i].length;
  }
  *index += field_number;
  return length;
}

/**
 * @brief Convert a Unix time to a 64-bit NTP timestamp.
 *
 * @param tv  Unix time.
 * @param ntp Receives the NTP seconds and fraction; nothing is done if NULL.
 */
void
conv_unix_to_ntp (struct timeval tv, struct ntp_time_t *ntp) {
  if (ntp == NULL)
    return;
  ntp->second = tv.tv_sec + 0x83AA7E80;
  ntp->fraction =
    (uint32_t) ((double) (tv.tv_usec + 1) * (double) (1LL << 32) * 1.0e-6);
}

/**
 * @brief Convert a 64-bit NTP timestamp to a Unix time.
 *
 * @param ntp NTP timestamp.
 * @param tv  Receives the Unix time; nothing is done if NULL.
 */
void
conv_ntp_to_unix (struct ntp_time_t ntp, struct timeval *tv) {
  if (tv == NULL)
    return;
  tv->tv_sec =
    ntp.second - 0x83AA7E80;  // the seconds from Jan 1, 1900 to Jan 1, 1970
  tv->tv_usec = (uint32_t) ((double) ntp.fraction * 1.0e6 / (double) (1LL << 32));
}

/**
 * @brief Value of the IPFIX flowDirection element (IANA IE 61, RFC 7011).
 *
 * Without a direction MAC and ethernet tracking the endpoint index i is
 * returned instead.
 *
 * @param flow  Flow.
 * @param i     Endpoint index (0 or 1) of the record being encoded.
 * @param param Tracking parameters holding the direction MAC.
 * @return IPFIX_FLOWDIRECTION_EGRESS if the source MAC of endpoint i matches
 * the direction MAC, IPFIX_FLOWDIRECTION_INGRESS if its destination MAC does.
 */
u_int8_t
ipfix_flow_direction (const struct FLOW *flow, int i,
                      const struct FLOWTRACKPARAMETERS *param) {
  if (param->direction_mac_set && param->track_level >= TRACK_FULL_VLAN_ETHER) {
    if (memcmp (flow->ethermac[i], param->direction_mac, 6) == 0)
      return (IPFIX_FLOWDIRECTION_EGRESS);
    if (memcmp (flow->ethermac[i ^ 1], param->direction_mac, 6) == 0)
      return (IPFIX_FLOWDIRECTION_INGRESS);
  }
  return ((u_int8_t) i);
}

/**
 * @brief Select which of the TMPLMAX templates a flow uses (IPv4, ICMPv4, IPv6
 * or ICMPv6).
 *
 * @param flow Flow.
 * @return TMPLV4, TMPLICMPV4, TMPLV6 or TMPLICMPV6.
 */
u_int
ipfix_flow_to_template_index (const struct FLOW *flow) {
  if (flow->af == AF_INET)
    return (flow->protocol == IPPROTO_ICMP) ? TMPLICMPV4 : TMPLV4;
  if (flow->af == AF_INET6)
    return (flow->protocol == IPPROTO_ICMPV6) ? TMPLICMPV6 : TMPLV6;
  return TMPLV4;
}

/**
 * @brief Write the packet header for the given export version at the start of
 * the packet.
 *
 * Count, length and sequence fields are left 0 and patched in place once the
 * packet is complete.
 *
 * @param packet  Packet buffer.
 * @param version Export version: 1, 5, 9 or 10.
 * @param param   Tracking parameters (export time, boot time).
 * @return Size of the header in bytes.
 */
u_int
export_build_flow_header (u_char *packet, u_int16_t version,
                          const struct FLOWTRACKPARAMETERS *param) {
  struct timeval now;
  u_int32_t sysUpTime;

  SET_EXPORT_NOW (now, param);

  sysUpTime = timeval_sub_ms (&now, &param->system_boot_time);

  switch (version) {
    case 1:
    case 5: {
      /* The NetFlow v1 header is exactly the first NETFLOW1_HEADER_SIZE octets of
     * the v5 one, so v1 copies only that much. The members that are not set are
     * 0. */
      struct NETFLOW5_HEADER hdr = {
        .version = htons (version),
        .sysUpTime = htonl (sysUpTime),
        .export_time = htonl ((u_int32_t) now.tv_sec),
        .export_time_nanoseconds = htonl ((u_int32_t) now.tv_usec * 1000),
        .sampling_interval =
          param->option.sample > 0
            ? htons ((0x01 << 14) | (param->option.sample & 0x3FFF))
            : 0,
      };
      u_int len = (version == 1) ? NETFLOW1_HEADER_SIZE : sizeof (hdr);
      memcpy (packet, &hdr, len);
      return len;
    }
    case 9: {
      struct NETFLOW9_HEADER hdr = {
        .version = htons (version),
        .sysUpTime = htonl (sysUpTime),
        .export_time = htonl ((u_int32_t) now.tv_sec),
      };
      memcpy (packet, &hdr, sizeof (hdr));
      return sizeof (hdr);
    }
    default: { /* 10 = IPFIX */
      struct IPFIX_HEADER hdr = {
        .version = htons (version),
        .export_time = htonl ((u_int32_t) now.tv_sec),
      };
      memcpy (packet, &hdr, sizeof (hdr));
      return sizeof (hdr);
    }
  }
}

/** Packets until templates are sent again: -1 = not built yet, 0 or less = send
 * with the next packet, reset to IPFIX_DEFAULT_TEMPLATE_INTERVAL after sending.
 */
static int ipfix_pkts_until_template = -1;

/** Largest L4 payload size in octets of an IPFIX, NetFlow v9 or PSAMP packet (--max-l4-payload-size). */
static u_int ipfix_max_l4_payload_size = IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE;

/** Data packets between templates (--template-refresh-packets). */
static u_int ipfix_template_refresh_packets = IPFIX_DEFAULT_TEMPLATE_INTERVAL;
/** Seconds after which templates are sent again; 0 disables (--template-refresh-seconds). */
static u_int ipfix_template_refresh_seconds = 0;

/** Template messages sent before the first data (--template-initial-count). */
static u_int ipfix_template_initial_count = 1;

/**
 * @brief Set how often the templates are sent before the first data.
 *
 * @param count Number of template messages; 0 keeps the default of 1, which
 *              sends the templates once, with the data.
 */
void
ipfix_set_template_initial_count (u_int count) {
  if (count != 0)
    ipfix_template_initial_count = count;
}

/**
 * @brief Number of template messages before the first data.
 */
u_int
ipfix_get_template_initial_count (void) {
  return ipfix_template_initial_count;
}

/**
 * @brief Set when templates are sent again.
 *
 * @param packets Data packets between templates; 0 keeps the default.
 * @param seconds Seconds between templates; 0 disables the time condition.
 */
void
ipfix_set_template_refresh (u_int packets, u_int seconds) {
  if (packets != 0)
    ipfix_template_refresh_packets = packets;
  ipfix_template_refresh_seconds = seconds;
}

/**
 * @brief Number of data packets between templates.
 */
u_int
ipfix_get_template_refresh_packets (void) {
  return ipfix_template_refresh_packets;
}

/**
 * @brief Seconds of a clock that does not jump.
 */
static time_t
monotonic_seconds (void) {
  struct timespec ts = { 0, 0 };

  clock_gettime (CLOCK_MONOTONIC, &ts);
  return ts.tv_sec;
}

/** When templates were last sent; valid if ipfix_template_sent_once. */
static time_t ipfix_template_sent_at = 0;
/** Flag indicating whether templates have been sent at least once. */
static int ipfix_template_sent_once = 0;

/**
 * @brief Record that the templates were sent.
 */
void
ipfix_templates_were_sent (void) {
  ipfix_template_sent_at = monotonic_seconds ();
  ipfix_template_sent_once = 1;
}

/**
 * @brief Milliseconds until the templates are old enough to be sent again.
 *
 * @return -1 if no template was sent yet or the time condition is disabled.
 */
int
ipfix_template_wait_ms (void) {
  time_t left;

  if (ipfix_template_refresh_seconds == 0 || !ipfix_template_sent_once)
    return -1;
  left = ipfix_template_sent_at + (time_t) ipfix_template_refresh_seconds -
    monotonic_seconds ();
  if (left <= 0)
    return 0;
  return left > INT_MAX / 1000 ? INT_MAX : (int) left * 1000;
}

/**
 * @brief Whether the templates are old enough to be sent again.
 */
int
ipfix_template_expired (void) {
  return ipfix_template_wait_ms () == 0;
}

/**
 * @brief Set the largest size of an IPFIX or NetFlow v9 packet.
 *
 * Call it before the first export.
 *
 * @param size Size in octets, from IPFIX_SOFTFLOWD_MIN_L4_PAYLOAD_SIZE to
 * IPFIX_SOFTFLOWD_LIMIT_L4_PAYLOAD_SIZE.
 */
void
ipfix_set_max_l4_payload_size (u_int size) {
  ipfix_max_l4_payload_size = size;
}

/**
 * @brief Get the largest L4 payload size of an IPFIX, NetFlow v9 or PSAMP packet.
 *
 * @return Size in octets.
 */
u_int
ipfix_get_max_l4_payload_size (void) {
  return ipfix_max_l4_payload_size;
}

/**
 * @brief Request that the templates be sent again with the next export packet.
 */
void
ipfix_resend_template (void) {
  if (ipfix_pkts_until_template > 0)
    ipfix_pkts_until_template = 0;
}

/**
 * @brief Tell whether a flow is ICMP (ICMPv4 for IPv4, ICMPv6 for IPv6).
 *
 * @param flow Flow.
 * @return 1 if the flow is ICMP, 0 otherwise.
 */
static int
valuate_icmp (const struct FLOW *flow) {
  if (flow->af == AF_INET)
    return flow->protocol == IPPROTO_ICMP;
  if (flow->af == AF_INET6)
    return flow->protocol == IPPROTO_ICMPV6;
  return 0;
}

/**
 * @brief Send a packet that carries only Template and Options sets.
 *
 * @param target       Destinations; all of them get the packet.
 * @param packet       Packet, starting with the export header.
 * @param len          Length of the packet.
 * @param count        Number of records in the packet (NetFlow v9 count).
 * @param data_records Number of Data Records in the packet (IPFIX sequence).
 * @param version      Export version: 9 or 10.
 * @param sequence     NetFlow v9 packet sequence number; advanced.
 * @param verbose_flag Verbose logging.
 * @return Negative on error.
 */
static int
send_template_packet (struct NETFLOW_TARGET *target, u_char *packet,
                      u_int len, u_int count, u_int data_records,
                      u_int16_t version, u_int *sequence, int verbose_flag) {
  if (version == 10) {
    MEMCPY (packet + offsetof (struct IPFIX_HEADER, length),
            &(u_int16_t) {htons (len)}, u_int16_t);
  } else {
    MEMCPY (packet + offsetof (struct NETFLOW9_HEADER, flows),
            &(u_int16_t) {htons (count)}, u_int16_t);
    MEMCPY (packet + offsetof (struct NETFLOW9_HEADER, sequence_number),
            &(u_int32_t) {htonl ((*sequence)++)}, u_int32_t);
  }
  return send_ipfix_destinations (target->num_destinations,
                                  target->destinations, 0, packet, len,
                                  data_records, verbose_flag);
}

/**
 * @brief Send flows as NetFlow v9 or IPFIX packets.
 *
 * Packet-framing loop that exports NetFlow v9 and IPFIX. Templates and the options record are sent first and
 * then every IPFIX_DEFAULT_TEMPLATE_INTERVAL packets; the records come from
 * ipfix_flow_to_flowset(), which builds them dynamically from the template
 * field lists.
 *
 * @param sp      Send parameters: flows, target, interface index, tracking
 * parameters and verbosity.
 * @param bi_flag IPFIX_BIFLAG_ON for biflow export.
 * @param version Export version: 9 or 10.
 * @return Number of packets sent, or -1 on error.
 */
static int
send_ipfix_flows (struct SENDPARAMETER sp, u_int8_t bi_flag,
                  u_int16_t version) {
  struct FLOW **flows = sp.flows;
  int num_flows = sp.num_flows;
  struct NETFLOW_TARGET *target = sp.target;
  struct FLOWTRACKPARAMETERS *param = sp.param;
  int verbose_flag = sp.verbose_flag;
  struct IPFIX_SET_HEADER *dh;
  u_int offset, last_af, i, j, num_packets, inc, last_valid, tmplindex;
  int8_t icmp_flag, last_icmp_flag;
  int r;
  u_int records = 0;
  u_char packet[ipfix_max_l4_payload_size];
  u_int64_t *flows_exported = &param->flows_exported;
  u_int64_t *records_sent = &param->records_sent;
  static u_int sequence = 1;
  static int initial_done = 0;
  u_int copy, copies;
  /* Set when the templates left no room for a record: send it first. */
  int skip_template = 0, with_template;
  /* Room in a packet; a multiple of 4 so that set padding always fits. */
  const u_int capacity = sizeof (packet) & ~3u;
  /* Records other than Flow Records in the current packet: all of them, and
   * the Options Data Records among them. */
  u_int header_records, option_data_records;
  int sent_to;

  if (version != 9 && version != 10)
    return (-1);

  if (ipfix_pkts_until_template == -1) {
    ipfix_init_exporter (&sp, bi_flag, version);
    ipfix_pkts_until_template = 0;
  }

  last_valid = num_packets = 0;
  for (j = 0; j < (u_int) num_flows || num_flows == 0;) {
    memset (packet, 0, sizeof (packet));
    offset = export_build_flow_header (packet, version, param);
    header_records = 0;
    option_data_records = 0;

    with_template = !skip_template &&
      (ipfix_pkts_until_template <= 0 || ipfix_template_expired ());
    skip_template = 0;
    if (with_template) {
      /* The templates may not fit in one packet: build them aside, then copy
       * them set by set, sending a packet whenever the next set does not fit
       * (RFC 7011 section 10.3.3). Each of these sets holds one record. */
      u_char sets[IPFIX_SOFTFLOWD_TEMPLATE_BUFFER_SIZE] = { 0 };
      u_int sets_len = 0, pos, set_len;
      struct IPFIX_SET_HEADER set;

      ipfix_put_templates (sets, &sets_len, bi_flag, version, &sp);
      ipfix_pkts_until_template = ipfix_template_refresh_packets;
      ipfix_templates_were_sent ();
      /* RFC 7011 section 8.4: before the first data, the templates can be sent
       * several times in messages of their own. */
      copies = initial_done ? 1 : ipfix_template_initial_count;
      initial_done = 1;
      for (copy = 0; copy < copies; copy++) {
        for (pos = 0; pos < sets_len; pos += set_len) {
          memcpy (&set, sets + pos, sizeof (set));
          set_len = ntohs (set.length);
          if (header_records > 0 && offset + set_len > capacity) {
            if (send_template_packet (target, packet, offset, header_records,
                                      option_data_records, version, &sequence,
                                      verbose_flag) < 0)
              return (-1);
            num_packets++;
            header_records = option_data_records = 0;
            memset (packet, 0, sizeof (packet));
            offset = export_build_flow_header (packet, version, param);
          }
          memcpy (packet + offset, sets + pos, set_len);
          offset += set_len;
          header_records++;
          /* A set ID from 256 is a Data Set: the Options Data Record. */
          if (ntohs (set.set_id) >= IPFIX_SOFTFLOWD_OPTION_TEMPLATE_ID)
            option_data_records++;
        }
        if (copies > 1 ||
            (target->is_loadbalance && target->num_destinations > 1)) {
          /* Template-only packet. */
          if (send_template_packet (target, packet, offset, header_records,
                                    option_data_records, version, &sequence,
                                    verbose_flag) < 0)
            return (-1);
          if (copies > 1)
            num_packets++;
          header_records = option_data_records = 0;
          memset (packet, 0, sizeof (packet));
          offset = export_build_flow_header (packet, version, param);
        }
      }
    }

    if (num_flows == 0) {
      /* Templates only, sent because of time. */
      if (header_records > 0) {
        if (send_template_packet (target, packet, offset, header_records,
                                  option_data_records, version, &sequence,
                                  verbose_flag) < 0)
          return (-1);
        num_packets++;
      }
      break;
    }

    dh = NULL;
    last_af = 0;
    last_icmp_flag = -1;
    records = 0;
    for (i = 0; i + j < (u_int) num_flows; i++) {
      icmp_flag = valuate_icmp (flows[i + j]);
      if (dh == NULL || (u_int) flows[i + j]->af != last_af ||
          icmp_flag != last_icmp_flag) {
        if (dh != NULL) {
          if (offset % 4 != 0) {
            dh->length += 4 - (offset % 4);
            offset += 4 - (offset % 4);
          }
          dh->length = htons (dh->length);
        }
        if (offset + sizeof (*dh) > capacity) {
          dh = NULL;
          break;
        }
        dh = (struct IPFIX_SET_HEADER *) (packet + offset);
        tmplindex = ipfix_flow_to_template_index (flows[i + j]);
        dh->set_id = ipfix_template_set_id (tmplindex);
        last_af = flows[i + j]->af;
        last_icmp_flag = icmp_flag;
        last_valid = offset;
        dh->length = sizeof (*dh);
        offset += sizeof (*dh);
      }
      r = ipfix_flow_to_flowset (flows[i + j], packet + offset,
                                 capacity - offset, &sp, &inc, bi_flag,
                                 version);
      if (r <= 0) {
        if (last_valid) {
          /* Drop the header of the set that has no record. */
          offset = last_valid;
          dh = NULL;
        }
        break;
      }
      records += (u_int) r;
      offset += inc;
      dh->length += inc;
      last_valid = 0;
      if (verbose_flag)
        logit (LOG_DEBUG, "Flow %d/%d: r %d offset %d ie %04x len %d(0x%04x)", r,
               i, j, offset, dh->set_id, dh->length, dh->length);
    }
    if (dh != NULL) {
      if (offset % 4 != 0) {
        dh->length += 4 - (offset % 4);
        offset += 4 - (offset % 4);
      }
      dh->length = htons (dh->length);
    }
    *records_sent += records;
    if (version == 10) {
      MEMCPY (packet + offsetof (struct IPFIX_HEADER, length),
              &(u_int16_t) {htons (offset)}, u_int16_t);
    } else {
      MEMCPY (packet + offsetof (struct NETFLOW9_HEADER, flows),
              &(u_int16_t) {htons (records + header_records)}, u_int16_t);
      MEMCPY (packet + offsetof (struct NETFLOW9_HEADER, sequence_number),
              &(u_int32_t) {htonl (sequence++)}, u_int32_t);
    }

    if (version == 10)
      sent_to =
        send_ipfix_destinations (target->num_destinations,
                                 target->destinations, target->is_loadbalance,
                                 packet, offset,
                                 records + option_data_records,
                                 verbose_flag);
    else
      sent_to =
        send_multi_destinations (target->num_destinations,
                                 target->destinations, target->is_loadbalance,
                                 packet, offset, verbose_flag);
    if (sent_to < 0)
      return (-1);
    /* RFC 7011 section 10.4: account for the records that a destination did
     * not get.  The caller counts a failure of -l. */
    if (!target->is_loadbalance)
      param->flows_dropped +=
        (u_int64_t) (target->num_destinations - sent_to) * records;
    num_packets++;
    ipfix_pkts_until_template--;

    skip_template = (i == 0 && with_template);

    j += i;
  }

  *flows_exported += j;
  param->packets_sent += num_packets;
  return (num_packets);
}
#if COMPAT_EXPORT != COMPAT_EXPORT_STATIC_SEPARATE
/**
 * @brief Send expired flows as NetFlow v9 packets.
 *
 * Not defined for --enable-compat-export=static-separate, where
 * compat/netflow9.c does this.
 *
 *
 * @param sp Send parameters: flows, target, interface index, tracking
 * parameters and verbosity.
 * @return Number of packets sent, or -1 on error.
 */
int
send_netflow_v9 (struct SENDPARAMETER sp) {
  return send_ipfix_flows (sp, 0, 9);
}
#endif /* COMPAT_EXPORT != COMPAT_EXPORT_STATIC_SEPARATE */

/**
 * @brief Send expired flows as IPFIX packets.
 *
 * @param sp Send parameters: flows, target, interface index, tracking
 * parameters and verbosity.
 * @return Number of packets sent, or -1 on error.
 */
int
send_ipfix (struct SENDPARAMETER sp) {
  return send_ipfix_flows (sp, 0, 10);
}

/**
 * @brief Send expired flows as IPFIX biflow packets.
 *
 * @param sp Send parameters: flows, target, interface index, tracking
 * parameters and verbosity.
 * @return Number of packets sent, or -1 on error.
 */
int
send_ipfix_bi (struct SENDPARAMETER sp) {
  return send_ipfix_flows (sp, 1, 10);
}
