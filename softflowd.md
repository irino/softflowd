---
Content-Style: text/css
generator: groff -Thtml, see www.gnu.org
---

------------------------------------------------------------------------

*SOFTFLOWD*(8) System Manager's Manual *SOFTFLOWD*(8)

**NAME**

softflowd --- Traffic flow monitoring

**SYNOPSIS**

**softflowd** \[**-6dDfghbalMN**\] \[**-L ***hoplimit*\]
\[**-T ***track_level*\] \[**-H ***mac_address*\] \[**-c ***ctl_sock*\]
\[

**-i ** \[ *\
if_ndx*:\]*interface* \] \[**-m ***max_flows*\] \[**-F ***mode*\]
\[**-I ***seconds*\] \[**-n ***host\[:port\]*\] \[**-p ***pidfile*\]
\[**-r ***pcap_file*\] \[**-t ***timeout_name=seconds*\]
\[**-v ***netflow_version*\] \[**-P ***transport_protocol*\]
\[**-A ***time_format*\] \[**-s ***sampling_rate*\]
\[**-C ***capture_length*\] \[**-R ***receive_port*\]
\[**-S ***send_interface_name*\] \[**-x ***number_of_mpls_labels*\]
\[**\--max-l4-payload-size ***bytes*\] \[**\--template-initial-count ***count*\] \[**\--template-refresh-packets ***packets*\] \[**\--template-refresh-seconds ***seconds*\] \[**-e ***exporter_ip_address*\]
\[bpf_expression\]

**DESCRIPTION**

**softflowd** is a software implementation of a flow-based network
traffic monitor. **softflowd** reads network traffic and gathers
information about active traffic flows. A \"traffic flow\" is
communication between two IP addresses or (if the overlying protocol is
TCP or UDP) address/port tuples.

The intended use of **softflowd** is as a software implementation of
Cisco's NetFlow(tm) traffic account system. **softflowd** supports data
export using versions 1, 5, 9 or 10 (a.k.a. IPFIX) of the NetFlow
protocol. **softflowd** can also run in statistics-only mode, where it
just collects summary information. However, too few statistics are
collected to make this mode really useful for anything other than
debugging.

Network traffic may be obtained by listening on a promiscuous network
interface (unless the **-N** option is given) or by reading stored
*pcap*(3) files, such as those written by *tcpdump*(8). Traffic may be
filtered with an optional *bpf*(4) program, specified on the
command-line as *bpf_expression*. **softflowd** is IPv6 capable and will
track IPv6 flows if the NetFlow export protocol supports it (currently
only NetFlow v.9 possesses an IPv6 export capability).

**softflowd** tries to track only active traffic flows. When the flow
has been quiescent for a period of time it is expired automatically.
Flows may also be expired early if they approach their traffic counts
exceed 2 Gib or if the number of flows being tracked exceeds *max_flows*
(default: 8192). In this last case, flows are expired oldest-first.

The two directions of a conversation are tracked as one flow (a
bidirectional flow, RFC 5103). The endpoints of the flow are put in
order by their addresses. When both ends have the same address, as in a
conversation on a loopback interface, the end with the lower port comes
first.

Upon expiry, the flow information is accumulated into statistics which
may be viewed using *softflowctl*(8). If the **-n** option has been
specified the flow information is formatted in a UDP datagram which is
compatible with versions 1, 5 or 9 of Cisco's NetFlow(tm) accounting
export format. These records are sent to the specified *host* and
*port*. The host may represent a unicast host or a multicast group.

The command-line options are as follows:

**-n** *host\[:port\]*, **\--netflow-dest** *host\[:port\]*

Specify the *host* and *port* that the accounting datagrams are to be
sent to. Without a port, 4739 is used. The host may be specified using a hostname or using a numeric
IPv4 or IPv6 address. Numeric IPv6 addresses should be enclosed in
square brackets to avoid ambiguity between the address and the port. The
destination port may be a portname listed in *services*(5) or a numeric
port. Comma can be used for specifying multiple destinations.

**-N**, **\--no-promisc**

Do not put the interface into promiscuous mode. Note that the interface
might be in promiscuous mode for some other reason.

**-i** \[ *\
if_ndx*:\]*interface*, **\--interface** \[ *\
if_ndx*:\]*interface*

Specify a network interface on which to listen for traffic. Either the
**-i** or the **-r** options must be specified.

**-r** *pcap_file*, **\--read** *pcap_file*

Specify that **softflowd** should read from a *pcap*(3) packet capture
file (such as one created with the **-w** option of *tcpdump*(8)) file
rather than a network interface. **softflowd** processes the whole
capture file and only expires flows when *max_flows* is exceeded. In
this mode, **softflowd** will not fork and will automatically print
summary statistics before exiting.

**-p** *pidfile*, **\--pidfile** *pidfile*

Specify an alternate location to store the process ID when in daemon
mode. Default is */var/run/softflowd.pid*

The daemon cannot remove the pid file when it exits; see **Privilege
Separation**.

**-c** *ctlsock*, **\--control-socket** *ctlsock*

Specify an alternate location for the remote control socket in daemon
mode. Default is */var/run/softflowd.ctl*

The daemon cannot remove the control socket when it exits; see
**Privilege Separation**.

**-m** *max_flows*, **\--max-flows** *max_flows*

Specify the maximum number of flows to concurrently track. The value
must be 1 or more. If this limit is exceeded, the flows which have least
recently seen traffic are forcibly expired. In practice, the actual
maximum may briefly exceed this limit by a small amount as expiry
processing happens less frequently than traffic collection. The default
is 8192 flows, which corresponds to slightly less than 800k of working
data. This value is also the maximum number of packets processed in one
pass of the main loop.

**-F** *mode*, **\--flow-lookup** *mode*

Select how active flows are looked up. *mode* may be one of: "tree" (one
tree of all flows), "hash-tree" (a hash table of trees: flows that share
a bucket are told apart by the tree; the default), or "hash" (a hash
table with room for one flow per bucket: when a different flow hashes to
an occupied bucket, the flow already there is expired at once and the
new flow takes its place). In "hash" mode a flow may therefore be
exported as several records, and the number of flows expired this way is
shown as "collision" in the statistics. The hash modes size the table
from *max_flows*. The hash function is xxHash if **softflowd** was built
with it (the configure script uses the system libxxhash if found and
**\--without-xxhash** disables it), otherwise a built-in FNV-1a.

**-t** *timeout_name=time*, **\--timeout** *timeout_name=time*

Set the timeout names *timeout_name* to *time*. Refer to the "Timeouts"
section for the valid timeout names and their meanings. The *time*
parameter may be specified using one of the formats explained in the
"Time Formats" section below.

**-d**, **\--foreground**

Specify that **softflowd** should not fork and daemonise itself.

**-6**, **\--track-ipv6**

Force **softflowd** to track IPv6 flows even if the NetFlow export
protocol does not support reporting them. This is useful for debugging
and statistics gathering only.

**-D**, **\--debug**

Places **softflowd** in a debugging mode. This implies the **-d** and
**-6** flags and turns on additional debugging output.

**-B** *size_bytes*, **\--pcap-buffer-size** *size_bytes*

Libpcap buffer size in bytes

**-b**, **\--bidirectional**

Bidirectional mode in IPFIX (-b work with -v 10). An ICMP or ICMPv6 flow is not exported as a biflow, because the type and code of a reply differ from those of the request: it is exported as one record for each direction, as without -b

**-a**, **\--adjust-time**

Adjusting time for reading pcap file (-a work with -r)

**-l**, **\--load-balance**

Load balancing mode for multiple destinations which are specified with
-n

**-x** *number_of_mpls_labels*, **\--mpls-labels**
*number_of_mpls_labels*

Specify the number of MPLS labels to export with each flow record. The
value must be between 1 and 10. MPLS label export is available for
NetFlow v9 and IPFIX and is not used for NetFlow v1 and v5. By default
no MPLS labels are exported.

**\--collector** \[*options*\]

Run as the simple collector of softflowd_collector instead of as an exporter.
This has to be the first argument, and the arguments after it are those of the
collector (see **softflowd \--collector \--help**). It reads data from the
network and needs no privileges, so do not run it as root.

**\--template-initial-count** *count*

Over UDP, send the NetFlow v9, IPFIX or PSAMP templates this many times in
messages of their own before the first data (1 to 100). The default is 1,
which sends them once, with the data.

**\--template-refresh-packets** *packets*

Send the NetFlow v9, IPFIX or PSAMP templates again after this many data
packets. The default is 16.

**\--template-refresh-seconds** *seconds*

Send the templates again when this time has passed since they were sent. The default is 600, and 0 disables this. Over UDP with a live capture, they are sent even while there is no data; otherwise they are sent with the next data.

**\--max-l4-payload-size** *bytes*

Set the largest size of the L4 payload of an IPFIX, NetFlow v9 or PSAMP
packet, from 512 to 65507 octets. The default is 1428. A value over 512 given
for IPFIX over UDP is logged as a warning. The size does not include the IP and UDP headers. To avoid fragmentation on a path with a small
MTU, use the MTU minus 28 octets for IPv4 or minus 48 octets for IPv6. With
TCP or SCTP (**-P**) it is the largest size of a message that is sent at
once. A PSAMP packet always has this size. A receiver of PSAMP (**-R**) with a
smaller value cuts the captured packets that do not fit in it. It is not used
for NetFlow v1 and v5.

**-h**, **\--help**

Display command-line usage information.

**-L** *hoplimit*, **\--hoplimit** *hoplimit*

Set the IPv4 TTL or the IPv6 hop limit to *hoplimit*. **softflowd** will
use the default system TTL when exporting flows to a unicast host. When
exporting to a multicast group, the default TTL will be 1 (i.e.
link-local).

**-T** *track_level*, **\--track** *track_level*

Specify which flow elements **softflowd** should be used to define a
flow. *track_level* may be one of: "ether" (track everything including
source and destination addresses, source and destination port, source
and destination ethernet address, vlanid and protocol), "vlan" (track
source and destination addresses, source and destination port, vlanid
and protocol), "full" (track source and destination addresses, source
and destination port and protocol in the flow, the default), "port" (the
same as "full", but the type of service is not tracked), "proto" (track
source and destination addresses and protocol), or "ip" (only track
source and destination addresses). Selecting either of the latter
options will produce flows with less information in them (e.g. TCP/UDP
ports will not be recorded). This will cause flows to be consolidated,
reducing the quantity of output and CPU load that **softflowd** will
place on the system at the cost of some detail being lost.

**-H** *mac_address*, **\--direction-mac** *mac_address*

Specify a MAC address to use for determining the IPFIX/NetFlow v9
*flowDirection* field. *mac_address* is given in the form
"aa:bb:cc:dd:ee:ff": six groups of one or two hexadecimal digits
separated by colons. For each flow record, if the source ethernet
address matches *mac_address* the record is reported as "egress", and if
the destination ethernet address matches *mac_address* the record is
reported as "ingress". If neither address matches (for example, transit
traffic between two other hosts), the historical canonical-ordering
behaviour is used instead.

This option requires ethernet addresses to be tracked, i.e. **-T**
*ether* must also be specified; otherwise the ethernet addresses needed
for the comparison are not available and *mac_address* is ignored.

If **-H** is not given and an interface is specified with **-i**,
**softflowd** will attempt to automatically detect the MAC address of
that interface and use it in place of an explicit *mac_address*.
Automatic detection is skipped when reading from a **-r** capture file,
since the capture may not have been taken on the system running
**softflowd**, and in that case **-H** should be specified explicitly.

**-v** *netflow_version*, **\--netflow-version** *netflow_version*

Specify which version of the NetFlow(tm) protocol **softflowd** should
use for export of the flow data. Supported versions are 1, 5, 9,
10(IPFIX), and psamp. Default is version 5.

**-P** *transport_protocol*, **\--export-protocol** *transport_protocol*

Specify transport layer protocol for exporting packets. Supported
transport layer protocols are udp, tcp, and sctp.

**-A** *time_format*, **\--absolute-time** *time_format*

Specify absolute time format form exporting records. Supported time
formats are sec, milli, micro, and nano.

**-s** *sampling_rate*, **\--sampling-rate** *sampling_rate*

Specify periodical sampling rate (denominator).

**-C** *capture_length*, **\--snaplen** *capture_length*

Specify length for packet capture (snaplen).

**-R** *receive_port*, **\--psamp-port** *receive_port*

Specify port number for PSAMP receive mode. The frames of the received
dataLinkFrameSection records are metered; they are taken to be Ethernet.
Records are decoded with the templates of their sender, so those received
before a template are dropped. Gaps in the
sequence numbers are logged. If *receive_port* is not in
the range 0 to 65535, the error is reported with the usage and the
default port 4739 is used.

**-S** *send_interface_name*, **\--send-interface**
*send_interface_name*

Specify send interface name. (This option works on Linux only because of
use of SO_BINDTODEVICE for setsockopt.)

**-e** *exporter_ip_address*, **\--exporter-ip** *exporter_ip_address*

Specify exporter IPv4 or IPv6 address.

**-f**, **\--full-transport-header-check**

Require the whole TCP, UDP or ICMP header instead of only the fields
**softflowd** uses (the ports, the TCP flags and the ICMP type and
code).

**-g**, **\--gauge-cpu-clock**

Gauge the CPU clock (total and export) for benchmarking. The clocks are
logged when **softflowd** exits: to the standard error, or to
*syslog*(3) if **softflowd** runs as a daemon.

**-I** *seconds*, **\--reinit-interval** *seconds*

Specify the interval in seconds for reinitialising the boot time. The
value may be followed by 'd', 'h' or 'm' for days, hours or minutes.

**-M**, **\--multithread**

Enable multithreaded operation. This is only available if **softflowd**
was built with pthread support. This is the default if pthread.h and
libpthread are found; **./configure \--disable-pthread** disables it.

Any further command-line arguments will be concatenated together and
applied as a *bpf*(4) packet filter. This filter will cause
**softflowd** to ignore the specified traffic.

**Timeouts**

**softflowd** will expire quiescent flows after user-configurable
periods. The exact timeout used depends on the nature of the flow. The
various timeouts that may be set from the command-line (using the **-t**
option) and their meanings are:

*general*

This is the general timeout applied to all traffic unless overridden by
one of the other timeouts.

*tcp*

This is the general TCP timeout, applied to open TCP connections.

*tcp.rst*

This timeout is applied to a TCP connection when a RST packet has been
sent by one or both endpoints.

*tcp.fin*

This timeout is applied to a TCP connection when a FIN packet has been
sent by both endpoints.

*udp*

This is the general UDP timeout, applied to all UDP connections.

*maxlife*

This is the maximum lifetime that a flow may exist for. All flows are
forcibly expired when they pass *maxlife* seconds. To disable this
feature, specify a *maxlife* of 0.

*expint*

Specify the interval between expiry checks. Increase this to group more
flows into a NetFlow packet. To disable this feature, specify a *expint*
of 0.

Flows may also be expired if there are not enough flow entries to hold
them or if their traffic exceeds 2 Gib in either direction.
*softflowctl*(8) may be used to print information on the average
lifetimes of flows and the reasons for their expiry.

**Time Formats**

**softflowd** command-line arguments that specify time may be expressed
using a sequence of the form: *time*\[*qualifier*\], where *time* is a
positive integer value and *qualifier* is one of the following:

**\<none\>**

seconds

**s** \| **S**

seconds

**m** \| **M**

minutes

**h** \| **H**

hours

**d** \| **D**

days

**w** \| **W**

weeks

Each member of the sequence is added together to calculate the total
time value.

Time format examples:

600

600 seconds (10 minutes)

10m

10 minutes

1h30m

1 hour 30 minutes (90 minutes)

**Run-time Control**

A daemonised **softflowd** instance may be controlled using the
*softflowctl*(8) command. This interface allows one to shut down the
daemon, force expiry of all tracked flows and extract debugging and
summary data. Also, receipt of a SIGTERM or SIGINT will cause
**softflowd** to exit, after expiring all flows (and thus sending flow
export packets if **-n** was specified on the command-line). If you do
not want to export flows upon shutdown, clear them first with
*softflowctl*(8) or use *softflowctl*(8) 's "exit" command.

Receipt of a SIGUSR1 logs the number of the tracked flows and of the
packets processed. Receipt of a SIGHUP logs that reloading the
configuration is not implemented; the configuration is not changed and
**softflowd** goes on.

**Privilege Separation**

When **softflowd** runs as a daemon (that is, without **-d**), it opens
the capture device, the export sockets, the control socket and the pid
file first. It then changes its root directory to */var/empty* and its
user to "nobody". The directory must exist; it may be changed at build
time with the **\--with-chrootdir** option of **configure**. Because
**softflowd** cannot remove files outside of the root directory, or in a
directory that the user "nobody" cannot write to, the pid file and the
control socket are left in place when the daemon exits. A **softflowd**
that does not run as a daemon removes the control socket when it exits.

**EXAMPLES**\
softflowd -i fxp0

This command-line will cause **softflowd** to listen on interface fxp0
and to run in statistics gathering mode only (i.e. no NetFlow data
export).

softflowd -i fxp0 -n 10.1.0.2:4432

This command-line will cause **softflowd** to listen on interface fxp0
and to export NetFlow v.5 datagrams on flow expiry to a flow collector
running on 10.1.0.2 port 4432.

softflowd -i fxp0 -n 10.1.0.2:4432,10.1.0.3:4432

This command-line will cause **softflowd** to listen on interface fxp0
and to export NetFlow v.5 datagrams on flow expiry to a flow collector
running on 10.1.0.2 port 4432 and 10.1.0.3 port 4432.

softflowd -i fxp0 -l -n 10.1.0.2:4432,10.1.0.3:4432

This command-line will cause **softflowd** to listen on interface fxp0
and to export NetFlow v.5 datagrams on flow expiry to a flow collector
running on 10.1.0.2 port 4432 and 10.1.0.3 port 4432 with load balncing
mode. Odd netflow packets will be sent to 10.1.0.2 port 4432 and even
netflow packets will be sent to 10.1.0.3 port 4432.

softflowd -v 5 -i fxp0 -n 10.1.0.2:4432 -m 65536 -t udp=1m30s

This command-line increases the number of concurrent flows that
**softflowd** will track to 65536 and increases the timeout for UDP
flows to 90 seconds.

softflowd -v 9 -i fxp0 -n 224.0.1.20:4432 -L 64

This command-line will export NetFlow v.9 flows to the multicast group
224.0.1.20. The export datagrams will have their TTL set to 64, so
multicast receivers can be many hops away.

softflowd -i fxp0 -p /var/run/sfd.pid.fxp0 -c /var/run/sfd.ctl.fxp0

This command-line specifies alternate locations for the control socket
and pid file. Similar command-lines are useful when running multiple
instances of **softflowd** on a single machine.

**FILES** *\
/var/run/softflowd.pid*

This file stores the process ID when **softflowd** is in daemon mode.
This location may be overridden using the **-p** command-line option.
The file is left in place when the daemon exits, and the next start
replaces it.

*/var/run/softflowd.ctl*

This is the remote control socket. **softflowd** listens on this socket
for commands from *softflowctl*(8). This location may be overridden
using the **-c** command-line option. The socket is left in place when
the daemon exits, and the next start replaces it. *softflowctl*(8) gets
a refused connection from a socket that is left.

**BUGS**

Currently **softflowd** does not handle maliciously fragmented packets
properly, i.e. packets fragemented such that the UDP or TCP header does
not fit into the first fragment. It will product correct traffic counts
when presented with maliciously fragmented packets, but will not record
TCP or UDP port information. Please report bugs in softflowd to
https://github.com/irino/softflowd/issues

**AUTHORS**

Damien Miller \<djm@mindrot.org\>\
Hitoshi Irino (current maintainer) \<irino@sfc.wide.ad.jp\>

**SEE ALSO**

*softflowctl*(8), *tcpdump*(8), *pcap*(3), *bpf*(4)

http://www.ietf.org/rfc/rfc3954.txt\
http://www.cisco.com/en/US/products/sw/netmgtsw/ps1964/products_implementation_design_guide09186a00800d6a11.html\
http://www.ietf.org/rfc/rfc5101.txt\
http://www.ietf.org/rfc/rfc5103.txt Debian November 17, 2019
*SOFTFLOWD*(8)

------------------------------------------------------------------------
