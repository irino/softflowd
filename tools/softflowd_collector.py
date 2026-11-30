#!/usr/bin/env python3
"""
softflowd_collector.py -- NetFlow v1/v5/v9 and IPFIX flow collector (standard library only).

The successor of collector.pl.  Prints the received flows as CSV with the
nfdump column names, or with -t as the text lines of collector.pl:

  tools/softflowd_collector.py [-p PORT] [-b ADDR] [-4 | -6] [-t]

The same as `softflowd_test_suite.py collect`.  softflowd_test.py (compat) and
softflowd_bench.py import this module for the decoder (Decoder) and the UDP
receiver (UdpSink).
"""

import argparse
import datetime
import ipaddress
import select
import socket
import struct
import sys
import threading
import time
from typing import Dict, List, Optional, Tuple

# ==========================================================================
# Collector: NetFlow v1/v5/v9 and IPFIX decoder, UDP sink, `collect`
# ==========================================================================

CSV_COLUMNS = ["ts", "te", "td", "sa", "da", "sp", "dp", "pr", "flg", "stos",
               "ipkt", "ibyt", "in", "out", "x"]

# Field type numbers shared by NetFlow v9 and IPFIX (RFC 3954 / IANA IPFIX
# registry); only the ones that are mapped to a CSV column are listed.
T_OCTETS, T_PACKETS, T_PROTO, T_TOS, T_TCP_FLAGS = 1, 2, 4, 5, 6
T_SPORT, T_SRC4, T_INPUT, T_DPORT, T_DST4, T_OUTPUT = 7, 8, 10, 11, 12, 14
T_LAST, T_FIRST = 21, 22
T_SRC6, T_DST6 = 27, 28
T_ICMP4, T_ICMP6 = 32, 139
T_FLOW_START_MS, T_FLOW_END_MS = 152, 153
T_SYSTEM_INIT_MS = 160

IP_TYPES = {T_SRC4: 4, T_DST4: 4, T_SRC6: 16, T_DST6: 16}
IPPROTO_ICMP, IPPROTO_ICMPV6 = 1, 58


def _value(raw: bytes) -> str:
    """Render a raw field value: an integer up to 8 bytes, hex otherwise."""
    if len(raw) <= 8:
        return str(int.from_bytes(raw, "big"))
    return raw.hex()


class _Drop(Exception):
    """The datagram is dropped; the reason is already in Decoder.notes."""


class Decoder:
    """Stateful decoder: keeps v9/IPFIX templates between datagrams.

    After feed(), `notes` holds why a datagram or a data set was dropped (the
    messages of collector.pl) and `last_header` the version and the sequence
    number of the datagram (None when it was dropped); -t prints them.
    """

    def __init__(self) -> None:
        # (version, exporter address, domain id, template id) -> template
        self._templates: Dict[tuple, dict] = {}
        # (exporter address, domain id) -> systemInitTimeMilliseconds
        self._sys_init: Dict[tuple, int] = {}
        self.dropped = 0
        self.notes: List[str] = []
        self.last_header: Optional[dict] = None

    # -- public ------------------------------------------------------------

    def feed(self, data: bytes, exporter: str = "") -> List[dict]:
        """Decode one datagram; returns a list of flow dicts."""
        self.notes = []
        self.last_header = None
        if len(data) < 16:  # shorter than the header of any version
            self.dropped += 1
            self.notes.append("Short packet received: %d < 16" % len(data))
            return []
        version = struct.unpack("!H", data[:2])[0]
        try:
            if version in (1, 5):
                return self._fixed(data, version)
            if version == 9:
                return self._v9(data, exporter)
            if version == 10:
                return self._ipfix(data, exporter)
            self.notes.append("Unsupported netflow version %d" % version)
        except _Drop:
            pass
        except (struct.error, IndexError, ValueError):
            self.notes.append("Malformed NetFlow v.%d packet" % version)
        self.last_header = None
        self.dropped += 1
        return []

    # -- NetFlow v1 / v5 ---------------------------------------------------

    def _fixed(self, data: bytes, version: int) -> List[dict]:
        hdr_len, rec_len = (16, 48) if version == 1 else (24, 48)
        count, uptime, secs, nsecs = struct.unpack("!HIII", data[2:16])
        need = hdr_len + count * rec_len
        if len(data) < need:
            self.notes.append("Short Netflow v.%d packet: %d < %d"
                              % (version, len(data), need))
            raise _Drop()
        seq = struct.unpack("!I", data[16:20])[0] if version == 5 else None
        self.last_header = {"version": version, "seq": seq}
        flows = []
        for i in range(count):
            off = hdr_len + i * rec_len
            rec = data[off:off + rec_len]
            if len(rec) < rec_len:
                raise ValueError("short record")
            if version == 1:
                (src, dst, nh, inp, out, pkts, octets, first, last, sport,
                 dport, _pad, proto, tos, flags) = struct.unpack(
                     "!IIIHHIIIIHHHBBB", rec[:41])
                extra = {}
            else:
                (src, dst, nh, inp, out, pkts, octets, first, last, sport,
                 dport, _pad1, flags, proto, tos, sas, das, smk, dmk) = \
                    struct.unpack("!IIIHHIIIIHHBBBBHHBB", rec[:46])
                extra = {"src_as": sas, "dst_as": das,
                         "src_mask": smk, "dst_mask": dmk}
            extra["nexthop"] = str(ipaddress.IPv4Address(nh))
            base = secs * 1000 + nsecs // 1000000
            flows.append({
                "sa": str(ipaddress.IPv4Address(src)),
                "da": str(ipaddress.IPv4Address(dst)),
                "sp": sport, "dp": dport, "pr": proto, "flg": flags,
                "stos": tos, "ipkt": pkts, "ibyt": octets,
                "in": inp, "out": out,
                "first_ms": base - ((uptime - first) % (1 << 32)),
                "last_ms": base - ((uptime - last) % (1 << 32)),
                "first_up": first, "last_up": last,
                "extra": extra,
            })
        return flows

    # -- NetFlow v9 --------------------------------------------------------

    def _v9(self, data: bytes, exporter: str) -> List[dict]:
        _ver, _count, uptime, secs, seq, domain = struct.unpack(
            "!HHIIII", data[:20])
        self.last_header = {"version": 9, "seq": seq}
        flows: List[dict] = []
        off = 20
        # Flowset lengths are taken as declared.  They are not required to be
        # multiples of 4: softflowd pads so that the *next* flowset starts on
        # a 4-byte boundary, which makes the length itself unaligned.
        while off + 4 <= len(data):
            fsid, flen = struct.unpack("!HH", data[off:off + 4])
            if flen < 4:
                break
            body = data[off + 4:off + flen]
            if fsid == 0:
                self._v9_templates(body, exporter, domain, options=False)
            elif fsid == 1:
                self._v9_templates(body, exporter, domain, options=True)
            elif fsid >= 256:
                tmpl = self._templates.get((9, exporter, domain, fsid))
                if tmpl is None:
                    self.dropped += 1
                    self.notes.append("No template %d (v.9, domain %d): data "
                                      "set dropped" % (fsid, domain))
                elif not tmpl["options"]:
                    base = secs * 1000
                    for rec in self._records(body, tmpl["fields"]):
                        flows.append(self._flow_from_fields(
                            rec, uptime_ms=uptime, export_ms=base))
            off += flen
        return flows

    def _v9_templates(self, body: bytes, exporter: str, domain: int,
                      options: bool) -> None:
        off = 0
        while off + 4 <= len(body):
            if options:
                tid, scope_len, opt_len = struct.unpack(
                    "!HHH", body[off:off + 6])
                off += 6
                specs = [struct.unpack("!HH", body[off + 4 * i:off + 4 * i + 4])
                         for i in range((scope_len + opt_len) // 4)]
                off += scope_len + opt_len
            else:
                tid, nfields = struct.unpack("!HH", body[off:off + 4])
                off += 4
                specs = [struct.unpack("!HH", body[off + 4 * i:off + 4 * i + 4])
                         for i in range(nfields)]
                off += 4 * nfields
            self._templates[(9, exporter, domain, tid)] = {
                "options": options, "fields": list(specs)}
            if options and off % 4 == 2:
                off += 2  # trailing padding of the options template set

    # -- IPFIX -------------------------------------------------------------

    def _ipfix(self, data: bytes, exporter: str) -> List[dict]:
        _ver, length, export_time, seq, domain = struct.unpack(
            "!HHIII", data[:16])
        self.last_header = {"version": 10, "seq": seq}
        flows: List[dict] = []
        off = 16
        end = min(length, len(data))
        while off + 4 <= end:
            sid, slen = struct.unpack("!HH", data[off:off + 4])
            if slen < 4:
                break
            body = data[off + 4:off + slen]
            if sid in (2, 3):
                self._ipfix_templates(body, exporter, domain, options=sid == 3)
            elif sid >= 256:
                tmpl = self._templates.get((10, exporter, domain, sid))
                if tmpl is None:
                    self.dropped += 1
                    self.notes.append("No template %d (v.10, domain %d): data "
                                      "set dropped" % (sid, domain))
                else:
                    for rec in self._records(body, tmpl["fields"]):
                        if tmpl["options"]:
                            self._note_options(rec, exporter, domain)
                        else:
                            flows.append(self._flow_from_fields(
                                rec, export_ms=export_time * 1000,
                                sys_init=self._sys_init.get((exporter, domain))))
            off += slen
        return flows

    def _ipfix_templates(self, body: bytes, exporter: str, domain: int,
                         options: bool) -> None:
        off = 0
        while off + 4 <= len(body):
            tid, nfields = struct.unpack("!HH", body[off:off + 4])
            off += 4
            if options:
                off += 2  # scope field count; scope fields are ordinary specs
            specs = []
            for _ in range(nfields):
                ie, flen = struct.unpack("!HH", body[off:off + 4])
                off += 4
                if ie & 0x8000:
                    off += 4  # enterprise number; the field is kept as "type"
                specs.append((ie & 0x7FFF, flen))
            self._templates[(10, exporter, domain, tid)] = {
                "options": options, "fields": specs}

    def _note_options(self, rec: List[Tuple[int, bytes]], exporter: str,
                      domain: int) -> None:
        for ftype, raw in rec:
            if ftype == T_SYSTEM_INIT_MS and len(raw) == 8:
                self._sys_init[(exporter, domain)] = int.from_bytes(raw, "big")

    # -- shared v9 / IPFIX -------------------------------------------------

    @staticmethod
    def _records(body: bytes, specs: List[Tuple[int, int]]):
        """Yield each record of a data set as a list of (type, raw bytes)."""
        fixed = sum(flen for _t, flen in specs if flen != 0xFFFF)
        variable = any(flen == 0xFFFF for _t, flen in specs)
        off = 0
        while off + fixed <= len(body) and (fixed or variable):
            rec = []
            for ftype, flen in specs:
                if flen == 0xFFFF:  # IPFIX variable-length field (RFC 7011)
                    flen = body[off]
                    off += 1
                    if flen == 255:
                        flen = struct.unpack("!H", body[off:off + 2])[0]
                        off += 2
                rec.append((ftype, body[off:off + flen]))
                off += flen
            yield rec

    @staticmethod
    def _flow_from_fields(rec: List[Tuple[int, bytes]],
                          uptime_ms: Optional[int] = None,
                          export_ms: Optional[int] = None,
                          sys_init: Optional[int] = None) -> dict:
        flow: dict = {"sp": 0, "dp": 0, "pr": 0, "flg": 0, "stos": 0,
                      "ipkt": 0, "ibyt": 0, "in": 0, "out": 0,
                      "sa": "0.0.0.0", "da": "0.0.0.0"}
        extra: Dict[str, str] = {}
        icmp: Optional[int] = None
        first = last = None
        simple = {T_SPORT: "sp", T_DPORT: "dp", T_PROTO: "pr",
                  T_TCP_FLAGS: "flg", T_TOS: "stos", T_PACKETS: "ipkt",
                  T_OCTETS: "ibyt", T_INPUT: "in", T_OUTPUT: "out"}
        for ftype, raw in rec:
            if ftype in IP_TYPES and len(raw) == IP_TYPES[ftype]:
                key = "sa" if ftype in (T_SRC4, T_SRC6) else "da"
                flow[key] = str(ipaddress.ip_address(raw))
            elif ftype in simple and len(raw) <= 8:
                flow[simple[ftype]] = int.from_bytes(raw, "big")
            elif ftype in (T_ICMP4, T_ICMP6) and len(raw) == 2:
                icmp = int.from_bytes(raw, "big")
            elif ftype == T_FIRST and len(raw) == 4:
                first = int.from_bytes(raw, "big")
            elif ftype == T_LAST and len(raw) == 4:
                last = int.from_bytes(raw, "big")
            elif ftype == T_FLOW_START_MS and len(raw) == 8:
                flow["first_ms"] = int.from_bytes(raw, "big")
            elif ftype == T_FLOW_END_MS and len(raw) == 8:
                flow["last_ms"] = int.from_bytes(raw, "big")
            else:
                extra["t%d" % ftype] = _value(raw)
        if icmp is not None and flow["pr"] in (IPPROTO_ICMP, IPPROTO_ICMPV6):
            flow["dp"] = icmp  # nfdump shows type * 256 + code here
        elif icmp is not None:
            extra["icmp"] = str(icmp)
        for key, rel in (("first_ms", first), ("last_ms", last)):
            if rel is None:
                continue
            if sys_init is not None:
                flow[key] = sys_init + rel
            elif uptime_ms is not None and export_ms is not None:
                flow[key] = export_ms - ((uptime_ms - rel) % (1 << 32))
            else:
                flow[key] = None
                extra["up_" + key[:-3]] = str(rel)
        flow["first_up"], flow["last_up"] = first, last
        flow["extra"] = extra
        return flow


def _fmt_time(ms: Optional[int]) -> str:
    if ms is None:
        return "-"
    dt = datetime.datetime.fromtimestamp(ms / 1000.0, datetime.timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S.") + "%03d" % (ms % 1000)


def flow_to_row(flow: dict) -> List[str]:
    """Format a decoded flow as the CSV columns in CSV_COLUMNS."""
    first, last = flow.get("first_ms"), flow.get("last_ms")
    dur = "%.3f" % ((last - first) / 1000.0) if first is not None and \
        last is not None else "-"
    extra = ";".join("%s=%s" % kv for kv in sorted(flow["extra"].items()))
    return [_fmt_time(first), _fmt_time(last), dur, flow["sa"], flow["da"],
            str(flow["sp"]), str(flow["dp"]), str(flow["pr"]),
            str(flow["flg"]), str(flow["stos"]), str(flow["ipkt"]),
            str(flow["ibyt"]), str(flow["in"]), str(flow["out"]),
            extra or "-"]


# ==========================================================================
# Text lines of collector.pl (-t)
# ==========================================================================

def fuptime(ms: int) -> str:
    """Format a time in milliseconds as collector.pl does: 1y2w3d4h5m6s.789.

    The milliseconds and the seconds are always there; a larger unit only when
    it is not zero.  (collector.pl printed the years from the weeks; here
    they are the years.)
    """
    r = ".%03u" % (ms % 1000)
    t = ms // 1000
    r = "%ds%s" % (t % 60, r)
    t //= 60
    for unit, size in (("m", 60), ("h", 24), ("d", 7), ("w", 52)):
        part = t % size
        if part:
            r = "%d%s%s" % (part, unit, r)
        t //= size
    if t:
        r = "%dy%s" % (t, r)
    return r


def text_timestamp(now: Optional[float] = None) -> str:
    """The local time as collector.pl puts it before each line."""
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(now))


def _text_time(flow: dict, which: str) -> str:
    """Start or finish of a flow: the uptime as collector.pl prints it, the
    local time when the exporter sends absolute times, "-" without a time."""
    up = flow.get(which + "_up")
    if up is not None:
        return fuptime(up)
    ms = flow.get(which + "_ms")
    if ms is None:
        return "-"
    return "%s.%03d" % (time.strftime("%Y-%m-%dT%H:%M:%S",
                                      time.localtime(ms // 1000)), ms % 1000)


def _text_endpoint(addr: str, port: int) -> str:
    return "[%s]:%d" % (addr, port) if ":" in addr else "%s:%d" % (addr, port)


def datagram_to_text(dec: "Decoder", data: bytes, exporter: str,
                     stamp=text_timestamp) -> Tuple[List[str], List[str]]:
    """Decode one datagram and return its lines as collector.pl prints them:
    (standard output lines, standard error lines).

    `stamp` returns the time at the start of a line; it is called for each
    line.
    """
    flows = dec.feed(data, exporter)
    out: List[str] = []
    err = ["%s %s" % (stamp(), note) for note in dec.notes]
    header = dec.last_header
    if header is None:
        return out, err
    seq = " seq %d" % header["seq"] if header["seq"] is not None else ""
    out.append("%s HEADER v.%d (%d flow%s)%s" % (
        stamp(), header["version"], len(flows),
        "" if len(flows) == 1 else "s", seq))
    for flow in flows:
        out.append(
            "%s from %s started %s finish %s proto %d %s > %s %d packets "
            "%d octets" % (
                stamp(), exporter, _text_time(flow, "first"),
                _text_time(flow, "last"), flow["pr"],
                _text_endpoint(flow["sa"], flow["sp"]),
                _text_endpoint(flow["da"], flow["dp"]),
                flow["ipkt"], flow["ibyt"]))
    return out, err


def datagrams_to_csv(datagrams: List[Tuple[bytes, str]]) -> str:
    """Decode datagrams in arrival order and return nfdump-style CSV text."""
    dec = Decoder()
    lines = [",".join(CSV_COLUMNS)]
    for data, exporter in datagrams:
        for flow in dec.feed(data, exporter):
            lines.append(",".join(flow_to_row(flow)))
    return "\n".join(lines) + "\n"


class UdpSink:
    """Background UDP receiver that stores every datagram it gets."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0,
                 store: bool = True) -> None:
        """Bind host:port (port 0 picks a free one).

        With store=False the datagrams are only counted (packets, octets) and
        then discarded, which is what a benchmark sink needs.
        """
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.sock.bind((host, port))
        self.port = self.sock.getsockname()[1]
        self.datagrams: List[Tuple[bytes, str]] = []
        self.packets = 0
        self.octets = 0
        self._store = store
        self._stop = threading.Event()
        self._last_rx = time.monotonic()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            ready, _, _ = select.select([self.sock], [], [], 0.1)
            if not ready:
                continue
            data, addr = self.sock.recvfrom(65535)
            self.packets += 1
            self.octets += len(data)
            if self._store:
                self.datagrams.append((data, addr[0]))
            self._last_rx = time.monotonic()

    def close(self, quiet: float = 0.3, timeout: float = 3.0) -> None:
        """Wait until no datagram arrived for `quiet` seconds, then stop."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and \
                time.monotonic() - self._last_rx < quiet:
            time.sleep(0.05)
        self._stop.set()
        self._thread.join()
        self.sock.close()


def collect_main() -> int:
    ap = argparse.ArgumentParser(
        description="Print NetFlow v1/v5/v9 and IPFIX flows received on a "
                    "UDP port (CSV, nfdump column names; with -t the lines "
                    "of collector.pl).",
        epilog="See also softflowd_test.py (backward compatibility test) and "
               "softflowd_bench.py (export benchmark); softflowd_test_suite.py "
               "runs all three.")
    ap.add_argument("-p", "--port", type=int, default=2055,
                    help="UDP port to listen on (default: 2055)")
    ap.add_argument("-b", "--bind", default=None,
                    help="address to listen on (default: 127.0.0.1, or ::1 "
                         "with -6)")
    ap.add_argument("-4", "--ipv4", action="store_true",
                    help="listen on IPv4 (the default)")
    ap.add_argument("-6", "--ipv6", action="store_true",
                    help="listen on IPv6")
    ap.add_argument("-t", "--text", action="store_true",
                    help="print the text lines of collector.pl instead of "
                         "CSV (errors go to standard error)")
    args = ap.parse_args()
    if args.ipv4 and args.ipv6:
        ap.error("The -4 and -6 are mutually exclusive")
    host = args.bind or ("::1" if args.ipv6 else "127.0.0.1")
    sink_sock = socket.socket(
        socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    sink_sock.bind((host, args.port))
    dec = Decoder()
    if not args.text:
        print(",".join(CSV_COLUMNS), flush=True)
    try:
        while True:
            data, addr = sink_sock.recvfrom(65535)
            if args.text:
                out, err = datagram_to_text(dec, data, addr[0])
                for line in err:
                    print(line, file=sys.stderr, flush=True)
                for line in out:
                    print(line, flush=True)
                continue
            for flow in dec.feed(data, addr[0]):
                print(",".join(flow_to_row(flow)), flush=True)
    except KeyboardInterrupt:
        return 0

if __name__ == "__main__":
    sys.exit(collect_main())
