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
 * @file psamp.h
 * @brief The information element IDs, the template ID and the layouts of the
 *   PSAMP records.
 */

#ifndef _PSAMP_H
#define _PSAMP_H

#include "softflowd.h"

/** @name IPFIX information element IDs used by the PSAMP record
 * @{ */
/** IPFIX information element selectionSequenceId (IANA ID 301). */
#define PSAMP_selectionSequenceId 301
/** IPFIX information element selectorAlgorithm (IANA ID 304). */
#define PSAMP_selectorAlgorithm 304
/** IPFIX information element samplingPacketInterval (IANA ID 305). */
#define PSAMP_samplingPacketInterval 305
/** IPFIX information element samplingPacketSpace (IANA ID 306). */
#define PSAMP_samplingPacketSpace 306
/** IPFIX information element digestHashValue (IANA ID 326). */
#define PSAMP_digestHashValue 326
/** IPFIX information element observationTimeMicroseconds (IANA ID 324). */
#define PSAMP_observationTimeMicroseconds 324
/** IPFIX information element dataLinkFrameSection (IANA ID 315). */
#define PSAMP_dataLinkFrameSection 315
/** IPFIX information element sectionExportedOctets (IANA ID 410). */
#define PSAMP_sectionExportedOctets 410
/** IPFIX information element dataLinkFrameSize (IANA ID 312). */
#define PSAMP_dataLinkFrameSize 312
/** IPFIX information element observationTimeSeconds (IANA ID 322). */
#define PSAMP_observationTimeSeconds 322
/** IPFIX information element observationTimeMilliseconds (IANA ID 323). */
#define PSAMP_observationTimeMilliseconds 323
/** IPFIX information element observationTimeNanoseconds (IANA ID 325). */
#define PSAMP_observationTimeNanoseconds 325
/** @} */

/** selectorAlgorithm value reported for sampling: systematic count-based sampling. */
#define PSAMP_selectorAlgorithm_count 1

/** Template ID of the PSAMP record exported by softflowd. */
#define PSAMP_SOFTFLOWD_TEMPLATE_ID 3072

int
psamp_send_template (struct NETFLOW_TARGET *target, time_t export_time);
int
send_psamp (const u_char *pkt, int caplen, struct timeval tv,
            struct NETFLOW_TARGET *target, uint64_t total_packets,
            int adjust_time);
int
recv_psamp (int rsock, struct CB_CTXT *cb_ctxt);
#endif /* _PSAMP_H */
