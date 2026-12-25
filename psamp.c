/*
 * Copyright 2019 Hitoshi Irino <irino@sfc.wide.ad.jp> All rights reserved.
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
 * @file psamp.c
 * @brief PSAMP (RFC 5476): the export of sampled packets as IPFIX records (-v
 *   psamp) and the receiving of them.
 */

#include "common.h"
#include "log.h"
#include "export_common.h"
#include "ipfix.h"
#include "psamp.h"
#include <pcap.h>

/** Size of the fixed-size fields that precede the frame section. */
#define PSAMP_FIXED_FIELDS_SIZE (sizeof (u_int64_t) + sizeof (struct ntp_time_t) + sizeof (u_int16_t))
/** Size of the frame section: what is left of a packet after the headers and the fixed-size fields. */
#define PSAMP_DATALINKFRAME_SIZE (ipfix_get_max_l4_payload_size() - sizeof (struct IPFIX_HEADER) - sizeof (struct IPFIX_SET_HEADER) - PSAMP_FIXED_FIELDS_SIZE)

/** Fields of the PSAMP data record: sequence id, observation time, exported octets and the frame section.
 * The length of the frame section is set by psamp_init_template (). */
static struct IPFIX_FIELD_SPECIFIER field_psamp[] = {
  {PSAMP_selectionSequenceId, sizeof (u_int64_t)},
  {PSAMP_observationTimeMicroseconds, sizeof (struct ntp_time_t)},
  {PSAMP_sectionExportedOctets, sizeof (u_int16_t)},
  {PSAMP_dataLinkFrameSection, 0}};

/** Number of the fields of the PSAMP data record. */
#define PSAMP_SOFTFLOWD_TEMPLATE_NRECORDS (sizeof (field_psamp) / sizeof (field_psamp[0]))

/** PSAMP template set: the set header followed by the field specifiers of field_psamp[]. */
struct PSAMP_SOFTFLOWD_TEMPLATE {
  struct IPFIX_TEMPLATE_SET_HEADER h;                                /**< Set header and template record header. */
  struct IPFIX_FIELD_SPECIFIER r[PSAMP_SOFTFLOWD_TEMPLATE_NRECORDS]; /**< Field specifiers. */
} __packed;
/** The PSAMP template. */
static struct PSAMP_SOFTFLOWD_TEMPLATE psamp_template;
/** Data packets until the template is sent again: -1 = not built yet, 0 or less = send with the next packet. */
static int psamp_pkts_until_template = -1;
/** Set after the first template, for --template-initial-count. */
static int psamp_initial_done = 0;

/**
 * @brief Build the PSAMP template set carried in IPFIX.
 *
 * @param template_p Template to fill.
 */
static void
psamp_init_template (struct PSAMP_SOFTFLOWD_TEMPLATE *template_p) {
  u_int index = 0;
  memset (template_p, 0, sizeof (*template_p));
  field_psamp[PSAMP_SOFTFLOWD_TEMPLATE_NRECORDS - 1].length = PSAMP_DATALINKFRAME_SIZE;
  template_p->h.c.set_id = htons (IPFIX_TEMPLATE_SET_ID);
  template_p->h.c.length = htons (sizeof (struct PSAMP_SOFTFLOWD_TEMPLATE));
  template_p->h.r.template_id = htons (PSAMP_SOFTFLOWD_TEMPLATE_ID);
  template_p->h.r.count = htons (PSAMP_SOFTFLOWD_TEMPLATE_NRECORDS);
  ipfix_init_fields (template_p->r, &index, field_psamp,
                     PSAMP_SOFTFLOWD_TEMPLATE_NRECORDS);
}

/**
 * @brief Send the PSAMP template to every destination.
 *
 * @param target      Destinations to send to.
 * @param export_time Export time of the message.
 * @return 0 on success, -1 on send error.
 */
int
psamp_send_template (struct NETFLOW_TARGET *target, time_t export_time) {
  u_char packet[sizeof (struct IPFIX_HEADER) + sizeof (psamp_template)];
  struct IPFIX_HEADER *ipfix = (struct IPFIX_HEADER *) packet;
  u_int copy, copies;

  if (psamp_pkts_until_template == -1)
    psamp_init_template (&psamp_template);
  copies = psamp_initial_done ? 1 : ipfix_get_template_initial_count ();

  ipfix->version = htons (NF_VERSION_IPFIX);
  ipfix->length = htons (sizeof (packet));
  ipfix->export_time = htonl (export_time);
  ipfix->sequence_number = 0;
  ipfix->observation_domain_id = 0;
  memcpy (packet + sizeof (*ipfix), &psamp_template, sizeof (psamp_template));
  psamp_pkts_until_template = ipfix_get_template_refresh_packets ();
  ipfix_templates_were_sent ();
  for (copy = 0; copy < copies; copy++)
    if (send_ipfix_destinations (target->num_destinations,
                                 target->destinations, 0, packet,
                                 sizeof (packet), 0, 0) < 0)
      return (-1);
  psamp_initial_done = 1;
  return 0;
}

/**
 * @brief Export one captured packet as a PSAMP record over IPFIX.
 *
 * The template is sent before the first data record and then every IPFIX_DEFAULT_TEMPLATE_INTERVAL data
 * packets; the data record is always a fixed-size packet.
 *
 * @param pkt           Captured packet (link layer onwards).
 * @param caplen        Captured length of pkt.
 * @param tv            Capture time.
 * @param target        Destinations to send to.
 * @param total_packets Running packet count, used as selectionSequenceId.
 * @param adjust_time   Non-zero to use the capture time as export time.
 * @return 1 on success, -1 on send error.
 */
int
send_psamp (const u_char *pkt, int caplen, struct timeval tv,
            struct NETFLOW_TARGET *target, uint64_t total_packets,
            int adjust_time) {
  const u_int max_size = ipfix_get_max_l4_payload_size();
  u_char packet[max_size];
  struct IPFIX_HEADER *ipfix = (struct IPFIX_HEADER *) packet;
  struct IPFIX_SET_HEADER *dh;
  u_int64_t sequenceId;
  struct ntp_time_t ntptime;
  u_int16_t exportedOctets;
  struct timeval now = tv;
  int offset = sizeof (struct IPFIX_HEADER);
  int copysize =
    caplen < (int) PSAMP_DATALINKFRAME_SIZE ? caplen : (int) PSAMP_DATALINKFRAME_SIZE;

  ipfix->version = htons (NF_VERSION_IPFIX);  // PSAMP uses IPFIX
  if (!adjust_time)
    gettimeofday (&now, NULL);
  ipfix->export_time = htonl (now.tv_sec);
  /* send_ipfix_destinations () sets it for each destination. */
  ipfix->sequence_number = 0;
  ipfix->observation_domain_id = 0;

  if (psamp_pkts_until_template <= 0 || ipfix_template_expired ()) {
    if (psamp_send_template (target, now.tv_sec) < 0)
      return (-1);
  }

  dh = (struct IPFIX_SET_HEADER *) &packet[offset];
  dh->set_id = htons (PSAMP_SOFTFLOWD_TEMPLATE_ID);
  dh->length =
    htons (max_size - sizeof (struct IPFIX_HEADER));
  offset += sizeof (struct IPFIX_SET_HEADER);

  /* The fields are not naturally aligned in the packet buffer. */
  sequenceId = htobe64 (total_packets);
  MEMCPY (&packet[offset], &sequenceId, sequenceId);
  offset += sizeof (sequenceId);

  conv_unix_to_ntp (tv, &ntptime);
  ntptime.second = htonl (ntptime.second);
  /* RFC 7011 section 6.1.9: observationTimeMicroseconds. */
  ntptime.fraction = htonl (ntptime.fraction & 0xfffff800);
  MEMCPY (&packet[offset], &ntptime, ntptime);
  offset += sizeof (ntptime);

  exportedOctets = htons (copysize);
  MEMCPY (&packet[offset], &exportedOctets, exportedOctets);
  offset += sizeof (exportedOctets);

  memcpy (&packet[offset], pkt, copysize);
  memset (&packet[offset + copysize], 0, max_size - offset - copysize);
  ipfix->length = htons (max_size);
  if (send_ipfix_destinations (target->num_destinations, target->destinations,
                               target->is_loadbalance,
                               packet, max_size, 1, 0) < 0)
    return (-1);
  psamp_pkts_until_template--;
  return 1;
}

/** The longest IPFIX message: the Length field of the header has 16 bits. */
#define IPFIX_MAX_MESSAGE_SIZE 65535

/**
 * @brief Receive one PSAMP packet from a socket and feed it to flow_cb() as if it had been captured.
 *
 * Only PSAMP data records originated by softflowd itself are processed.
 *
 * @param rsock   UDP socket to read from.
 * @param cb_ctxt Context passed on to flow_cb().
 * @return 1 if a record was processed, 0 if the set is not a softflowd PSAMP data record, -1 on error.
 */
int
recv_psamp (int rsock, struct CB_CTXT *cb_ctxt) {
  /* RFC 7011 section 10: any IPFIX message, whatever --max-l4-payload-size is. */
  char buf[IPFIX_MAX_MESSAGE_SIZE];
  struct IPFIX_HEADER *ipfix = (struct IPFIX_HEADER *) buf;
  struct ntp_time_t ntptime;
  struct timeval tv;
  uint16_t exportedOctets;
  struct pcap_pkthdr pkthdr;
  int recvsize = 0;
  int offset = 0;
  int msg_end, set_end;
  memset (buf, 0, sizeof (buf));
  recvsize = recv (rsock, buf, sizeof (buf), 0);
  if (recvsize < 0) {
    perror ("recv");
    return -1;
  } else if ((size_t) recvsize <
             (sizeof (struct IPFIX_HEADER) +
              sizeof (struct IPFIX_SET_HEADER) + sizeof (uint64_t) +
              sizeof (struct ntp_time_t) + sizeof (uint16_t))) {
    logit (LOG_DEBUG, "recv_psamp: recvsize: %d is shorter than needed size",
           recvsize);
    return -1;
  }
  offset = sizeof (struct IPFIX_HEADER);
  struct IPFIX_SET_HEADER *sh = (struct IPFIX_SET_HEADER *) &buf[offset];
  offset += sizeof (struct IPFIX_SET_HEADER);
  if (ntohs (ipfix->version) != NF_VERSION_IPFIX)
    return -1;
  /* RFC 7011 section 9.1: discard a malformed message.  The message has to be
   * in the datagram, and the set in the message. */
  msg_end = ntohs (ipfix->length);
  set_end = sizeof (struct IPFIX_HEADER) + ntohs (sh->length);
  if (msg_end > recvsize || set_end > msg_end || ntohs (sh->length) < sizeof (*sh))
    return -1;
  if (ntohs (sh->set_id) != PSAMP_SOFTFLOWD_TEMPLATE_ID)
    return 0;  // This function only processes psamp data records originated by softflowd.

  /* The set has to hold the fixed fields. */
  if (set_end < offset + (int) (sizeof (uint64_t) + sizeof (struct ntp_time_t) +
                                sizeof (uint16_t)))
    return -1;

  // disregard selectionSequenceId
  offset += sizeof (uint64_t);

  // observationTimeMicroseconds
  MEMCPY (&ntptime, &buf[offset], ntptime);
  offset += sizeof (struct ntp_time_t);
  ntptime.second = ntohl (ntptime.second);
  ntptime.fraction = ntohl (ntptime.fraction);
  conv_ntp_to_unix (ntptime, &tv);
  /* pcap_pkthdr.ts is a struct bpf_timeval on some platforms (e.g. OpenBSD),
   * so it cannot be passed to conv_ntp_to_unix() directly. */
  pkthdr.ts.tv_sec = tv.tv_sec;
  pkthdr.ts.tv_usec = tv.tv_usec;

  //sectionExportedOctets
  MEMCPY (&exportedOctets, &buf[offset], exportedOctets);
  pkthdr.caplen = pkthdr.len = ntohs (exportedOctets);
  offset += sizeof (exportedOctets);
  /* The frame section cannot be longer than the set. */
  if (pkthdr.caplen > (size_t) (set_end - offset))
    pkthdr.caplen = set_end - offset;

  flow_cb ((u_char *) cb_ctxt, &pkthdr, (const u_char *) &buf[offset]);
  return 1;
}
