/*
 * Copyright (c) 2002 Damien Miller.  All rights reserved.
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
 * @file common.h
 * @brief Definitions shared by every source file: system headers, fallbacks for
 *   what a platform lacks, packet-header constants and helper macros.
 */

#ifndef _SFD_COMMON_H
#define _SFD_COMMON_H

#include "config.h"

/** Makes the BSD-style struct ip, tcphdr and udphdr visible on Linux. */
#define _BSD_SOURCE     /* Needed for BSD-style struct ip,tcp,udp on Linux */
/** The recommended replacement of _BSD_SOURCE on Linux. */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE /* It is recommended to use instead of _BSD_SOURCE on Linux */
#endif

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>

#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <arpa/inet.h>
#if defined(HAVE_NETINET_IF_ETHER_H)
#if defined(HAVE_NET_IF_ARP_H)
#include <net/if_arp.h>
#endif
#include <netinet/if_ether.h>
#elif defined(HAVE_NET_IF_ETHER_H)
#include <net/if_ether.h>
#elif defined(HAVE_NET_ETHERNET_H)
#include <net/ethernet.h>
#else
#error "No header providing struct ether_header found"
#endif
#include <unistd.h>
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netdb.h>
#include <limits.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <syslog.h>
#include <time.h>
#include <netdb.h>

#if defined(HAVE_NET_BPF_H)
#include <net/bpf.h>
#elif defined(HAVE_PCAP_BPF_H)
#include <pcap-bpf.h>
#endif
#if defined(HAVE_INTTYPES_H)
#include <inttypes.h>
#endif

#if defined(HAVE_SYS_ENDIAN_H)
#include <sys/endian.h>
#elif defined(HAVE_ENDIAN_H)
#include <endian.h>
#endif

/* Copy a multi-byte object to or from a packet buffer that may be unaligned.
 * MEMCPY (dst, src, obj) copies sizeof (obj) bytes from src to dst as
 * memcpy (dst, src, sizeof (obj)) does; dst and src are pointers. obj is the
 * object or the type being copied. It is used only for sizeof and __typeof__
 * and is not evaluated. The default uses memcpy. ENABLE_DIRECT_COPIES selects
 * the legacy direct pointer casting, kept to check regressions against it; it
 * needs __typeof__, which is a GNU extension. */
#ifndef ENABLE_DIRECT_COPIES
/**
 * Copy sizeof (obj) bytes from src to dst; both may be unaligned. obj is
 * used only for sizeof and is not evaluated.
 */
#define MEMCPY(dst, src, obj) memcpy ((dst), (src), sizeof (obj))
#else
/**
 * Copy sizeof (obj) bytes from src to dst using direct assignment (__typeof__).
 */
#define MEMCPY(dst, src, obj) \
  (*(__typeof__ (obj) *) (dst) = *(const __typeof__ (obj) *) (src))
#endif

/* The name of the program */
/** The name of the program. */
#define PROGNAME "softflowd"

/* The name of the program */
/** The version of the C version of the program. */
#define PROGVER "2.0.0"

/* Default pidfile */
/** Default path of the pid file. */
#define DEFAULT_PIDFILE "/var/run/" PROGNAME ".pid"

/* Default control socket */
/** Default path of the control socket. */
#define DEFAULT_CTLSOCK "/var/run/" PROGNAME ".ctl"

/**
 * Embed the string msg in the object file, as the ident of the OpenBSD
 * sources does.
 */
#define RCSID(msg)                              \
  static /**/ const char *const flowd_rcsid[] = \
    {(const char *) flowd_rcsid, "\100(#)" msg}

#ifndef IP_OFFMASK
/**
 * Mask of the fragment offset in the flags and offset field of an IPv4
 * header.
 */
#define IP_OFFMASK 0x1fff /* mask for fragmenting bits */
#endif
#ifndef IPV6_VERSION
/** Version 6 in the upper 4 bits of the first octet of an IPv6 header. */
#define IPV6_VERSION 0x60
#endif
#ifndef IPV6_VERSION_MASK
/** Mask of the version in the first octet of an IPv6 header. */
#define IPV6_VERSION_MASK 0xf0
#endif
#ifndef IPV6_FLOWINFO_MASK
/**
 * Mask of the traffic class and the flow label of an IPv6 header, in
 * network byte order.
 */
#define IPV6_FLOWINFO_MASK ntohl (0x0fffffff)
#endif
#ifndef IPV6_FLOWLABEL_MASK
/** Mask of the flow label of an IPv6 header, in network byte order. */
#define IPV6_FLOWLABEL_MASK ntohl (0x000fffff)
#endif

#ifndef _PATH_DEVNULL
/** Path of the null device. */
#define _PATH_DEVNULL "/dev/null"
#endif

#ifndef MIN
/** The smaller of a and b; each is evaluated twice. */
#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#endif
#ifndef MAX
/** The larger of a and b; each is evaluated twice. */
#define MAX(a, b) (((a) > (b)) ? (a) : (b))
#endif
#ifndef offsetof
/** Offset in octets of member in type, for a system that has no offsetof. */
#define offsetof(type, member) ((size_t) &((type *) 0)->member)
#endif

#if defined(__GNUC__)
#ifndef __dead
#define __dead __attribute__ ((__noreturn__))
#endif
#ifndef __packed
#define __packed __attribute__ ((__packed__))
#endif
#endif

#if !defined(HAVE_INT8_T) && defined(OUR_CFG_INT8_T)
typedef OUR_CFG_INT8_T int8_t;
#endif
#if !defined(HAVE_INT16_T) && defined(OUR_CFG_INT16_T)
typedef OUR_CFG_INT16_T int16_t;
#endif
#if !defined(HAVE_INT32_T) && defined(OUR_CFG_INT32_T)
typedef OUR_CFG_INT32_T int32_t;
#endif
#if !defined(HAVE_INT64_T) && defined(OUR_CFG_INT64_T)
typedef OUR_CFG_INT64_T int64_t;
#endif
#if !defined(HAVE_U_INT8_T) && defined(OUR_CFG_U_INT8_T)
typedef OUR_CFG_U_INT8_T u_int8_t;
#endif
#if !defined(HAVE_U_INT16_T) && defined(OUR_CFG_U_INT16_T)
typedef OUR_CFG_U_INT16_T u_int16_t;
#endif
#if !defined(HAVE_U_INT32_T) && defined(OUR_CFG_U_INT32_T)
typedef OUR_CFG_U_INT32_T u_int32_t;
#endif
#if !defined(HAVE_U_INT64_T) && defined(OUR_CFG_U_INT64_T)
typedef OUR_CFG_U_INT64_T u_int64_t;
#endif

#ifdef HAVE_BSD_STRING_H
#include <bsd/string.h>
#endif
#ifdef HAVE_BSD_UNISTD_H
#include <bsd/unistd.h>
#endif
#ifndef HAVE_STRLCPY
/**
 * Copy src to dst of size siz, always NUL-terminated (for a system that
 * has no strlcpy ()). Returns the length of src.
 */
size_t
strlcpy (char *dst, const char *src, size_t siz);
#endif
#ifndef HAVE_STRLCAT
/**
 * Append src to dst of size siz, always NUL-terminated (for a system
 * that has no strlcat ()). Returns the length that it tried to create.
 */
size_t
strlcat (char *dst, const char *src, size_t siz);
#endif
#ifndef HAVE_CLOSEFROM
/**
 * Close all the file descriptors from lowfd up (for a system that has no
 * closefrom ()).
 */
void
closefrom (int lowfd);
#endif

#ifndef HAVE_STRUCT_IP6_EXT
/** @brief The generic IPv6 extension header, for a system that has no struct ip6_ext. */
struct ip6_ext {
  u_int8_t ip6e_nxt; /**< Next header */
  u_int8_t ip6e_len; /**< Length in units of 8 octets, not counting the first 8 octets */
} __packed;
#endif

/* following lines are copy from unistd.h in Linux for avoidance warnings in compilation */
#if defined(HAVE_SETRESGID) && !defined(_GNU_SOURCE)
/**
 * @brief Set the real, effective, and saved GID.
 * @param __ruid Real GID
 * @param __euid Effective GID
 * @param __suid Saved GID
 * @return 0 on success, or -1 on error.
 */
extern int
setresgid (uid_t __ruid, uid_t __euid, uid_t __suid);
#endif
#if defined(HAVE_SETRESUID) && !defined(_GNU_SOURCE)
/**
 * @brief Set the real, effective, and saved UID.
 * @param __ruid Real UID
 * @param __euid Effective UID
 * @param __suid Saved UID
 * @return 0 on success, or -1 on error.
 */
extern int
setresuid (uid_t __ruid, uid_t __euid, uid_t __suid);
#endif

#if defined(HAVE_DECL_HTONLL) && !defined(HAVE_DECL_HTOBE64)
#define htobe64 htonll
#endif

#ifndef ETH_ALEN
// https://cdn.kernel.org/pub/linux/kernel/people/marcelo/linux-2.4/include/linux/if_ether.h
/** Octets in an Ethernet address. */
#define ETH_ALEN 6 /* Octets in one ethernet addr   */
#endif             /* ETH_ALEN */

#ifndef ETH_P_MPLS_UC
/** EtherType of MPLS unicast. */
#define ETH_P_MPLS_UC 0x8847 /* MPLS Unicast traffic         */
#endif                       /* ETH_P_MPLS_UC */
#ifndef MPLS_LS_S_MASK
/** Mask of the bottom-of-stack bit in an MPLS label stack entry. */
#define MPLS_LS_S_MASK 0x00000100
#endif /* MPLS_LS_S_MASK */
#ifndef MPLS_LS_S_SHIFT
/** Shift of the bottom-of-stack bit in an MPLS label stack entry. */
#define MPLS_LS_S_SHIFT 8
#endif           /* MPLS_LS_S_SHIFT */
#ifndef IFNAMSIZ /* defined in <net/if.h> in linux */
/** Size of the buffer of an interface name, with the terminating NUL. */
#define IFNAMSIZ 16
#endif /* IFNAMSIZ */

#ifdef __APPLE__
#include <libkern/OSByteOrder.h>
#define htobe64(x) OSSwapHostToBigInt64 (x)
#endif /* __APPLE__ */

/* Set 'now' to last_packet_time (-a) or real wall-clock time.
 * Exporters must call this before computing export_time to ensure reproducibility. */
/**
 * Set now to the time of the last packet with -a, otherwise to the
 * wall-clock time. The exporters call it before they compute
 * export_time, so that the output can be reproduced.
 */
#define SET_EXPORT_NOW(now, param)       \
  do {                                   \
    if ((param)->adjust_time)            \
      (now) = (param)->last_packet_time; \
    else                                 \
      gettimeofday (&(now), NULL);       \
  } while (0)

#endif /* _SFD_COMMON_H */
