#!/usr/bin/env python3
"""Regression test of the flow collectors: softflowd_collector (C), softflowd_collector+ (C++)
and rsoftflowd_collector (Rust) against tools/softflowd_collector.py (Python).

usage:
  tools/collector_regress.py [--c PATH] [--cpp PATH] [--rust PATH] [--quick]
  tools/collector_regress.py -h                      full description

Only the Python 3 standard library is used; no nfdump and no root privileges are needed.
All traffic stays on 127.0.0.1.
"""
import argparse
import glob
import os
import random
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from typing import List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import softflowd_collector as reference  # noqa: E402
import softflowd_test_helper as helper  # noqa: E402
from softflowd_test_helper import PROJECT_ROOT, print_green, print_red, print_yellow  # noqa: E402
from softflowd_test_parity import parity_make_pcaps  # noqa: E402

DESCRIPTION = __doc__

EPILOG = """\
What is tested
  The same datagrams go to the Python collector (in this process, the reference) and to each
  collector that is given or found, over UDP on 127.0.0.1, once for the CSV output and once for
  the text output (-t).  What a collector prints must be identical to the reference, for the CSV
  rows, the lines of -t (without the time stamp that starts a line) and the lines for the standard
  error.  The collectors run with TZ=Asia/Tokyo, so that the local time of -t is checked too.

  The datagrams, in this order, so that the templates that the first ones announce are used by
  the next ones:
    exports   softflowd -r PCAP with -v 1, 5, 9, 10 (and IPFIX with absolute times, biflow,
              Ethernet, VLAN and MPLS options) and -v psamp, for the sample pcaps of
              tools/gen_ci_smoke_pcap.py (IPv4, IPv6, VLAN, slow, many flows, loopback).
    crafted   NetFlow v1 and v5 with the edge values of the fields, v9 and IPFIX with options
              templates, variable length fields, enterprise fields, a template without fields,
              IPv6 addresses to compress, absolute times, a short datagram, an unknown version and
              a data set whose template is not known.
    cut       the first datagrams cut at every length.
    flipped   the datagrams with one to six octets changed, some of them cut (--seed).
  A datagram that makes the Python collector fail (a time that Python cannot show, as year 10000)
  is left out; the other collectors print "-" for such a time.

Collectors
  --c, --cpp and --rust give the path of a collector; the default is the file in the build
  directory of the tree (./softflowd_collector, cpp/build/softflowd_collector+,
  rust/target/release/rsoftflowd_collector).  A collector that is not found is skipped; at least
  one is needed.  --softflowd is the softflowd that makes the exports (default ./softflowd); without
  it only the crafted datagrams are used.

Time
  The full run (about 47000 datagrams) takes about 4 minutes with one collector, and about one
  minute more for each further collector; most of it is the exports of softflowd and the Python
  reference.  --quick (about 9000 datagrams) takes about one minute, and is meant for a quick check
  of a change.

Exit status
  0 when every collector prints what the reference prints, 1 when one does not, 2 when no collector
  is found.
"""

STAMP = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d ")
TIMEZONE = "Asia/Tokyo"


# ==========================================================================
# The datagrams
# ==========================================================================

def export(softflowd: str, pcap: str, args: List[str]) -> List[bytes]:
    """The datagrams of softflowd -r PCAP ARGS, as it sends them to a local socket."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.8)
    port = sock.getsockname()[1]
    subprocess.run([softflowd, "-r", pcap, *args, "-n", "127.0.0.1:%d" % port, "-d"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    datagrams = []
    try:
        while True:
            datagrams.append(sock.recvfrom(70000)[0])
    except socket.timeout:
        pass
    sock.close()
    return datagrams


def exports(softflowd: str, pcap_dir: str) -> List[bytes]:
    option_sets = [["-v", "1"], ["-v", "5"], ["-v", "9"], ["-v", "10"],
                   ["-v", "10", "-A", "milli"], ["-v", "10", "-A", "micro"], ["-v", "10", "-b"],
                   ["-v", "9", "-T", "ether"], ["-v", "10", "-x", "3", "-T", "full"],
                   ["-v", "10", "-T", "vlan"], ["-v", "psamp"]]
    out: List[bytes] = []
    for pcap in sorted(glob.glob(os.path.join(pcap_dir, "*.pcap"))):
        for args in option_sets:
            out.extend(export(softflowd, pcap, args))
    return out


def ip4(s):
    return socket.inet_aton(s)


def v5_rec(**k):
    d = dict(src="10.0.0.1", dst="10.0.0.2", nh="0.0.0.0", i=1, o=2, pk=4, by=184, first=5, last=9,
             sp=1030, dp=22, fl=0x1b, pr=6, tos=0x10, sas=65001, das=65002, sm=24, dm=24)
    d.update(k)
    return struct.pack("!4s4s4sHHIIIIHHBBBBHHBBH", ip4(d["src"]), ip4(d["dst"]), ip4(d["nh"]), d["i"], d["o"],
                       d["pk"], d["by"], d["first"], d["last"], d["sp"], d["dp"], 0, d["fl"], d["pr"],
                       d["tos"], d["sas"], d["das"], d["sm"], d["dm"], 0)


def v1_rec(**k):
    d = dict(src="10.0.0.1", dst="10.0.0.2", nh="0.0.0.0", i=1, o=2, pk=4, by=184, first=5, last=9,
             sp=1030, dp=22, pr=6, tos=0, fl=2)
    d.update(k)
    r = struct.pack("!4s4s4sHHIIIIHHHBBB", ip4(d["src"]), ip4(d["dst"]), ip4(d["nh"]), d["i"], d["o"],
                    d["pk"], d["by"], d["first"], d["last"], d["sp"], d["dp"], 0, d["pr"], d["tos"], d["fl"])
    return r + b"\0" * (48 - len(r))


def v5(recs, up=1, secs=1700000000, ns=0, seq=7, count=None):
    return struct.pack("!HHIIIIBBH", 5, len(recs) if count is None else count, up, secs, ns, seq, 0, 0, 0) + b"".join(recs)


def v1(recs, up=1, secs=1700000000, ns=0, count=None):
    return struct.pack("!HHIII", 1, len(recs) if count is None else count, up, secs, ns) + b"".join(recs)


def fs(sid, body, pad=False):
    """v9 flowset / IPFIX set: id, length, body."""
    return struct.pack("!HH", sid, 4 + len(body)) + body


def v9_msg(sets, up=100000, secs=1700000000, seq=3, domain=0, count=None):
    return struct.pack("!HHIIII", 9, len(sets) if count is None else count, up, secs, seq, domain) + b"".join(sets)


def ipfix_msg(sets, export=1700000000, seq=5, domain=0, length=None):
    body = b"".join(sets)
    return struct.pack("!HHIII", 10, 16 + len(body) if length is None else length, export, seq, domain) + body


def tmpl_v9(tid, specs):
    return struct.pack("!HH", tid, len(specs)) + b"".join(struct.pack("!HH", t, l) for t, l in specs)


def tmpl_ipfix(tid, specs, scope=None):
    b = struct.pack("!HH", tid, len(specs))
    if scope is not None:
        b += struct.pack("!H", scope)
    for t, l in specs:
        if t & 0x8000:
            b += struct.pack("!HHI", t, l, 12345)
        else:
            b += struct.pack("!HH", t, l)
    return b


def v6(s):
    return socket.inet_pton(socket.AF_INET6, s)


def crafted():
    out = []
    # v1 / v5
    out.append(v5([v5_rec(), v5_rec(src="192.0.2.1", dst="198.51.100.9", nh="10.9.9.9", first=0, last=86400000 * 3 + 7)]))
    out.append(v5([]))
    out.append(v5([v5_rec(first=2**32 - 1, last=0, pk=2**32 - 1, by=2**32 - 1, sp=65535, dp=771, pr=255)], up=5))
    out.append(v1([v1_rec(), v1_rec(first=7 * 86400000, last=7 * 86400000 + 61000)]))
    out.append(v5([v5_rec()], count=3))
    out.append(v1([v1_rec()], count=2))
    out.append(b"\x00\x05\x00\x01")
    out.append(struct.pack("!HHIII", 7, 1, 0, 0, 0))
    out.append(struct.pack("!HHIIII", 9, 1, 0, 0, 0, 0))
    out.append(struct.pack("!HHIII", 10, 16, 0, 0, 0))
    # v9: template + data, options, padding, unknown template, flowset len < 4
    f4 = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (2, 4), (1, 4), (22, 4), (21, 4), (10, 2), (14, 2), (5, 1), (6, 1)]
    rec = ip4("10.1.1.1") + ip4("10.2.2.2") + struct.pack("!HHBIIIIHHBB", 5000, 443, 6, 10, 1500, 1000, 4000, 3, 4, 0, 0x18)
    out.append(v9_msg([fs(0, tmpl_v9(300, f4)), fs(300, rec + rec)]))
    out.append(v9_msg([fs(300, rec)], seq=4))
    out.append(v9_msg([fs(301, rec)], seq=5))
    out.append(v9_msg([fs(1, struct.pack("!HHH", 400, 4, 4) + struct.pack("!HHHH", 1, 4, 160, 8) + b"\0\0")]))
    out.append(v9_msg([fs(1, struct.pack("!HHH", 401, 4, 4) + struct.pack("!HHHH", 1, 4, 160, 8))]))
    out.append(v9_msg([fs(2, b"abcd"), fs(300, rec), struct.pack("!HH", 300, 2)]))
    out.append(v9_msg([fs(0, struct.pack("!HH", 310, 5) + struct.pack("!HH", 8, 4))]))  # too few specs
    out.append(v9_msg([fs(0, struct.pack("!HH", 311, 0)), fs(311, b"\0\0\0\0")]))
    out.append(v9_msg([fs(0, struct.pack("!HH", 312, 2) + struct.pack("!HHHH", 8, 4, 12, 4)), fs(312, ip4("1.2.3.4") + ip4("5.6.7.8") + b"\0\0\0")]))
    out.append(v9_msg([fs(0, tmpl_v9(320, [(8, 4), (12, 4), (32, 2), (4, 1)])), fs(320, ip4("1.1.1.1") + ip4("2.2.2.2") + struct.pack("!HB", 0x0301, 1) + ip4("1.1.1.1") + ip4("2.2.2.2") + struct.pack("!HB", 0x0302, 6))]))
    out.append(v9_msg([fs(0, tmpl_v9(321, [(8, 4), (12, 4), (32, 2), (4, 1), (999, 12), (998, 9), (997, 3), (996, 0), (2, 9)])),
                       fs(321, ip4("1.1.1.1") + ip4("2.2.2.2") + struct.pack("!HB", 0x0301, 17) + bytes(range(12)) + bytes(range(9)) + b"abc" + b"" + bytes(9))]))
    out.append(v9_msg([fs(0, tmpl_v9(322, [(27, 16), (28, 16), (27, 4), (8, 16), (7, 2)])),
                       fs(322, v6("2001:db8::1") + v6("::") + b"abcd" + bytes(16) + struct.pack("!H", 80))]))
    # IPFIX
    fi = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (2, 8), (1, 8), (22, 4), (21, 4)]
    r = ip4("10.1.1.1") + ip4("10.2.2.2") + struct.pack("!HHBQQII", 5000, 443, 6, 10, 1500, 1000, 4000)
    out.append(ipfix_msg([fs(2, tmpl_ipfix(256, fi)), fs(256, r + r)]))
    out.append(ipfix_msg([fs(256, r)], seq=6))
    out.append(ipfix_msg([fs(257, r)], seq=7))
    opt = tmpl_ipfix(258, [(144, 4), (160, 8)], scope=1)
    out.append(ipfix_msg([fs(3, opt), fs(258, struct.pack("!IQ", 1, 1699999990000))]))
    out.append(ipfix_msg([fs(256, r)], seq=8))
    out.append(ipfix_msg([fs(2, tmpl_ipfix(259, [(8, 4), (12, 4), (152, 8), (153, 8), (7, 2)])),
                          fs(259, ip4("1.1.1.1") + ip4("2.2.2.2") + struct.pack("!QQH", 1700000000123, 1700000001456, 9))]))
    out.append(ipfix_msg([fs(2, tmpl_ipfix(260, [(8, 4), (12, 4), (152, 8), (153, 8)])),
                          fs(260, ip4("1.1.1.1") + ip4("2.2.2.2") + struct.pack("!QQ", 2**63, 5))]))
    out.append(ipfix_msg([fs(2, tmpl_ipfix(261, [(8, 4), (12, 4), (0x8000 | 1000, 4), (96, 0xFFFF), (5, 1)])),
                          fs(261, ip4("1.1.1.1") + ip4("2.2.2.2") + b"\0\0\0\7" + bytes([3]) + b"abc" + bytes([6]))]))
    out.append(ipfix_msg([fs(2, tmpl_ipfix(262, [(8, 4), (12, 4), (96, 0xFFFF)])),
                          fs(262, ip4("1.1.1.1") + ip4("2.2.2.2") + bytes([255]) + struct.pack("!H", 300) + bytes(300))]))
    out.append(ipfix_msg([fs(2, tmpl_ipfix(263, [(96, 0xFFFF)])), fs(263, bytes([2]) + b"ab")]))
    out.append(ipfix_msg([fs(2, tmpl_ipfix(264, [(8, 4), (96, 0xFFFF)])), fs(264, ip4("1.1.1.1") + bytes([200]) + b"short")]))
    out.append(ipfix_msg([fs(2, tmpl_ipfix(265, [])), fs(265, b"\0\0\0\0")]))
    out.append(ipfix_msg([fs(2, tmpl_ipfix(266, [(27, 16), (28, 16), (139, 2), (4, 1)])),
                          fs(266, v6("fe80::1:0:0:1") + v6("1:0:0:2:0:0:0:3") + struct.pack("!HB", 0x8000, 58) + v6("::ffff:1.2.3.4") + v6("2001:db8:0:0:1:0:0:1") + struct.pack("!HB", 0x0100, 1))]))
    out.append(ipfix_msg([fs(2, tmpl_ipfix(267, [(8, 4), (22, 4), (21, 4)])), fs(267, ip4("3.3.3.3") + struct.pack("!II", 100, 2**32 - 5))]))
    out.append(ipfix_msg([fs(256, r)], length=20))
    out.append(ipfix_msg([fs(2, tmpl_ipfix(268, [(8, 4), (7, 2)])), struct.pack("!HH", 268, 3)]))
    out.append(ipfix_msg([fs(2, tmpl_ipfix(269, [(8, 4)])[:-2])]))
    out.append(ipfix_msg([fs(3, struct.pack("!HHH", 270, 1, 1) + struct.pack("!HH", 160, 8))]))
    return out



def mutations(seeds: List[bytes], rnd: random.Random, flips: int, cut_seeds: int) -> List[bytes]:
    """The first `cut_seeds` datagrams cut at every length, then `flips` datagrams of the seeds with
    one to six octets changed (some of them cut)."""
    out: List[bytes] = []
    for data in seeds[:cut_seeds]:
        for length in range(len(data) + 1):
            out.append(data[:length])
    for _ in range(flips):
        data = bytearray(rnd.choice(seeds))
        if not data:
            continue
        for _ in range(rnd.choice([1, 1, 2, 3, 6])):
            data[rnd.randrange(len(data))] = rnd.randrange(256)
        if rnd.random() < 0.2:
            data = data[:rnd.randrange(len(data) + 1)]
        out.append(bytes(data))
    return out


# ==========================================================================
# The reference and the collectors
# ==========================================================================

def reference_run(datagrams: List[bytes]):
    """What the Python collector prints: (CSV lines, lines of -t, lines of the standard error).
    An int is the index of a datagram that makes it fail."""
    decoder_csv, decoder_text = reference.Decoder(), reference.Decoder()
    csv = [",".join(reference.CSV_COLUMNS)]
    text_out: List[str] = []
    text_err: List[str] = []
    for i, data in enumerate(datagrams):
        try:
            for flow in decoder_csv.feed(data, "127.0.0.1"):
                csv.append(",".join(reference.flow_to_row(flow)))
            out, err = reference.datagram_to_text(decoder_text, data, "127.0.0.1", stamp=lambda: "")
            text_out += [line[1:] for line in out]
            text_err += [line[1:] for line in err]
        except Exception:  # pylint: disable=broad-except
            return i
    return csv, text_out, text_err


def free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def run_collector(binary: str, datagrams: List[bytes], text: bool) -> Tuple[List[str], List[str], int]:
    """Runs a collector, sends the datagrams and returns (standard output, standard error, status)."""
    port = free_port()
    with tempfile.TemporaryFile() as out_file, tempfile.TemporaryFile() as err_file:
        # The output goes to files: a pipe that nobody reads would stop the collector.
        proc = subprocess.Popen([binary, "-p", str(port)] + (["-t"] if text else []),
                                stdout=out_file, stderr=err_file,
                                env=dict(os.environ, TZ=TIMEZONE))
        time.sleep(0.5)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for i, data in enumerate(datagrams):
            sock.sendto(data, ("127.0.0.1", port))
            if i % 50 == 49:
                time.sleep(0.02)  # the receive buffer of the collector is large, but not endless
        time.sleep(1.0)
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        out_file.seek(0)
        err_file.seek(0)
        return (out_file.read().decode(errors="replace").splitlines(),
                err_file.read().decode(errors="replace").splitlines(), proc.returncode)


def show_diff(expected: List[str], got: List[str], limit: int = 10) -> None:
    import difflib
    shown = 0
    for line in difflib.unified_diff(expected, got, "reference", "collector", lineterm="", n=0):
        print("    " + line[:200])
        shown += 1
        if shown >= limit:
            print("    ...")
            return


def compare(name: str, binary: str, datagrams: List[bytes], expected) -> bool:
    csv, text_out, text_err = expected
    ok = True
    out, _err, status = run_collector(binary, datagrams, False)
    same = out == csv and status == 0
    print("  %-34s CSV    %s (%d rows, status %d)" % (name, "same" if same else "DIFFERENT",
                                                      len(out) - 1, status))
    if not same:
        ok = False
        show_diff(csv, out)
    out, err, status = run_collector(binary, datagrams, True)
    out = [STAMP.sub("", line) for line in out]
    err = [STAMP.sub("", line) for line in err]
    same_out, same_err = out == text_out, err == text_err
    print("  %-34s -t     %s (%d lines, status %d)" % (name, "same" if same_out and status == 0
                                                       else "DIFFERENT", len(out), status))
    print("  %-34s -t err %s (%d lines)" % (name, "same" if same_err else "DIFFERENT", len(err)))
    if not (same_out and status == 0):
        ok = False
        show_diff(text_out, out)
    if not same_err:
        ok = False
        show_diff(text_err, err)
    return ok


def find(given: Optional[str], default: str) -> Optional[str]:
    path = given or os.path.join(PROJECT_ROOT, default)
    return path if os.path.isfile(path) and os.access(path, os.X_OK) else None


def main() -> int:
    ap = argparse.ArgumentParser(description=DESCRIPTION, epilog=EPILOG,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--c", help="softflowd_collector (default: ./softflowd_collector)")
    ap.add_argument("--cpp", help="softflowd_collector+ (default: cpp/build/softflowd_collector+)")
    ap.add_argument("--rust", help="rsoftflowd_collector "
                                   "(default: rust/target/release/rsoftflowd_collector)")
    ap.add_argument("--softflowd", help="softflowd that makes the exports (default: ./softflowd)")
    ap.add_argument("--seed", type=int, default=1, help="seed of the flipped datagrams (default: 1)")
    ap.add_argument("--quick", action="store_true", help="fewer datagrams")
    args = ap.parse_args()

    collectors = [(name, find(path, default)) for name, path, default in (
        ("C", args.c, "softflowd_collector"),
        ("C++", args.cpp, "cpp/build/softflowd_collector+"),
        ("Rust", args.rust, "rust/target/release/rsoftflowd_collector"))]
    for name, path in collectors:
        if path is None:
            print_yellow("%s collector not found: skipped" % name)
    collectors = [(name, path) for name, path in collectors if path]
    if not collectors:
        print_red("no collector found (see -h)")
        return 2

    os.environ["TZ"] = TIMEZONE
    time.tzset()
    softflowd = find(args.softflowd, "softflowd")
    seeds = crafted()
    with tempfile.TemporaryDirectory() as pcap_dir:
        if softflowd:
            parity_make_pcaps(pcap_dir)
            seeds = exports(softflowd, pcap_dir) + seeds
        else:
            print_yellow("softflowd not found: only the crafted datagrams")
    cut_seeds, flips = (10, 300) if args.quick else (40, 1500)
    corpus = seeds + mutations(seeds, random.Random(args.seed), flips, cut_seeds)
    excluded = 0
    while True:
        expected = reference_run(corpus)
        if isinstance(expected, int):
            del corpus[expected]
            excluded += 1
            continue
        break
    print("%d datagrams (%d of the exports and the crafted ones; %d left out), the reference prints "
          "%d CSV rows, %d lines of -t and %d lines for the standard error"
          % (len(corpus), len(seeds), excluded, len(expected[0]) - 1, len(expected[1]),
             len(expected[2])))
    failed = []
    for name, path in collectors:
        print(name + ": " + path)
        if not compare(name, path, corpus, expected):
            failed.append(name)
    if failed:
        print_red("different from the Python collector: " + ", ".join(failed))
        return 1
    print_green("every collector prints what the Python collector prints")
    return 0


if __name__ == "__main__":
    sys.exit(main())
