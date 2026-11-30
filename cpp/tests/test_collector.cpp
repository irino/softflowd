// Tests of the decoder and the output of the collector softflowd_collector+.
// The expected outputs are those of tools/softflowd_collector.py.
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <string>
#include <vector>

#include "softflowd_cpp/collector.hpp"

using namespace softflowd_cpp;

namespace {

// Generated from the output of tools/softflowd_collector.py; do not edit by hand.
struct GoldenCase {
  const char *name;   ///< What it tests.
  const char *hex;    ///< The datagram.
  const char *csv;    ///< The CSV rows, one per line.
  const char *text;   ///< The lines for -t, "T" is the time stamp.
  const char *notes;  ///< The lines for the standard error.
};
const GoldenCase kGolden[] = {
  {"v5",
   "00050002000000016553f1000000000000000007000000000a0000010a000002000000000001000200000004000000b8000000050000000904060016001b0610fde9fdea18180000c0000201c63364090a0909090001000200000004000000b8000000000f73140704060016001b0610fde9fdea18180000",
   "2023-09-26 05:10:32.708,2023-09-26 05:10:32.712,0.004,10.0.0.1,10.0.0.2,1030,22,6,27,16,4,184,1,2,dst_as=65002;dst_mask=24;nexthop=0.0.0.0;src_as=65001;src_mask=24\n2023-11-14 22:13:19.999,2023-09-29 05:10:32.710,-4035767.289,192.0.2.1,198.51.100.9,1030,22,6,27,16,4,184,1,2,dst_as=65002;dst_mask=24;nexthop=10.9.9.9;src_as=65001;src_mask=24\n",
   "T HEADER v.5 (2 flows) seq 7\nT from 192.0.2.9 started 0s.005 finish 0s.009 proto 6 10.0.0.1:1030 > 10.0.0.2:22 4 packets 184 octets\nT from 192.0.2.9 started 0s.000 finish 3d0s.007 proto 6 192.0.2.1:1030 > 198.51.100.9:22 4 packets 184 octets\n",
   ""},
  {"v1",
   "00010002000000016553f100000000000a0000010a000002000000000001000200000004000000b80000000500000009040600160000060002000000000000000a0000010a000002000000000001000200000004000000b8240c8400240d724804060016000006000200000000000000",
   "2023-09-26 05:10:32.708,2023-09-26 05:10:32.712,0.004,10.0.0.1,10.0.0.2,1030,22,6,2,0,4,184,1,2,nexthop=0.0.0.0\n2023-10-03 05:10:32.703,2023-10-03 05:11:33.703,61.000,10.0.0.1,10.0.0.2,1030,22,6,2,0,4,184,1,2,nexthop=0.0.0.0\n",
   "T HEADER v.1 (2 flows)\nT from 192.0.2.9 started 0s.005 finish 0s.009 proto 6 10.0.0.1:1030 > 10.0.0.2:22 4 packets 184 octets\nT from 192.0.2.9 started 1w0s.000 finish 1w1m1s.000 proto 6 10.0.0.1:1030 > 10.0.0.2:22 4 packets 184 octets\n",
   ""},
  {"v9",
   "00090003000186a06553f10000000003000000000000003c012c000d00080004000c000400070002000b00020004000100020004000100040016000400150004000a0002000e00020005000100060001012c004a0a0101010a020202138801bb060000000a000005dc000003e800000fa00003000400180a0101010a020202138801bb060000000a000005dc000003e800000fa0000300040018012d00270a0101010a020202138801bb060000000a000005dc000003e800000fa0000300040018",
   "2023-11-14 22:11:41.000,2023-11-14 22:11:44.000,3.000,10.1.1.1,10.2.2.2,5000,443,6,24,0,10,1500,3,4,-\n2023-11-14 22:11:41.000,2023-11-14 22:11:44.000,3.000,10.1.1.1,10.2.2.2,5000,443,6,24,0,10,1500,3,4,-\n",
   "T HEADER v.9 (2 flows) seq 3\nT from 192.0.2.9 started 1s.000 finish 4s.000 proto 6 10.1.1.1:5000 > 10.2.2.2:443 10 packets 1500 octets\nT from 192.0.2.9 started 1s.000 finish 4s.000 proto 6 10.1.1.1:5000 > 10.2.2.2:443 10 packets 1500 octets\n",
   "No template 301 (v.9, domain 0): data set dropped\n"},
  {"v9_data_only",
   "00090001000186a06553f1000000000400000000012c00270a0101010a020202138801bb060000000a000005dc000003e800000fa0000300040018",
   "2023-11-14 22:11:41.000,2023-11-14 22:11:44.000,3.000,10.1.1.1,10.2.2.2,5000,443,6,24,0,10,1500,3,4,-\n",
   "T HEADER v.9 (1 flow) seq 4\nT from 192.0.2.9 started 1s.000 finish 4s.000 proto 6 10.1.1.1:5000 > 10.2.2.2:443 10 packets 1500 octets\n",
   ""},
  {"ipfix_sysinit",
   "000a00876553f10000000005000000000002002c0100000900080004000c000400070002000b00020004000100020008000100080016000400150004000300120102000200010090000400a0000801020010000000010000018bcfe540f0010000290a0101010a020202138801bb06000000000000000a00000000000005dc000003e800000fa0",
   "2023-11-14 22:13:11.000,2023-11-14 22:13:14.000,3.000,10.1.1.1,10.2.2.2,5000,443,6,0,0,10,1500,0,0,-\n",
   "T HEADER v.10 (1 flow) seq 5\nT from 192.0.2.9 started 1s.000 finish 4s.000 proto 6 10.1.1.1:5000 > 10.2.2.2:443 10 packets 1500 octets\n",
   ""},
  {"ipfix_var",
   "000a00456553f1000000000500000000000200200105000500080004000c000483e80004000030390060ffff00050001010500150101010102020202000000070361626306",
   "-,-,-,1.1.1.1,2.2.2.2,0,0,0,0,6,0,0,0,0,t1000=7;t96=6382179\n",
   "T HEADER v.10 (1 flow) seq 5\nT from 192.0.2.9 started - finish - proto 0 1.1.1.1:0 > 2.2.2.2:0 0 packets 0 octets\n",
   ""},
  {"ipfix_v6",
   "000a008e6553f10000000005000000000002001c010a0005001b0010001c0010008b00020004000103e7000c010a0062fe8000000000000000010000000000010001000000000002000000000000000380003a000102030405060708090a0b00000000000000000000ffff0102030400000000000000000000000000000000010001000102030405060708090a0b",
   "-,-,-,fe80::1:0:0:1,1:0:0:2::3,0,32768,58,0,0,0,0,0,0,t999=000102030405060708090a0b\n-,-,-,::ffff:102:304,::,0,256,1,0,0,0,0,0,0,t999=000102030405060708090a0b\n",
   "T HEADER v.10 (2 flows) seq 5\nT from 192.0.2.9 started - finish - proto 58 [fe80::1:0:0:1]:0 > [1:0:0:2::3]:32768 0 packets 0 octets\nT from 192.0.2.9 started - finish - proto 1 [::ffff:102:304]:0 > [::]:256 0 packets 0 octets\n",
   ""},
  {"ipfix_abs",
   "000a004a6553f10000000005000000000002001c0103000500080004000c00040098000800990008000700020103001e01010101020202020000018bcfe5687b0000018bcfe56db00009",
   "2023-11-14 22:13:20.123,2023-11-14 22:13:21.456,1.333,1.1.1.1,2.2.2.2,9,0,0,0,0,0,0,0,0,-\n",
   "T HEADER v.10 (1 flow) seq 5\nT from 192.0.2.9 started 2023-11-14T22:13:20.123 finish 2023-11-14T22:13:21.456 proto 0 1.1.1.1:9 > 2.2.2.2:0 0 packets 0 octets\n",
   ""},
  {"ipfix_nosysinit",
   "000a00346553f100000000050000000000020014010b0003000800040016000400150004010b00100303030300000064fffffffb",
   "2023-11-14 22:13:10.100,2024-01-03 15:15:57.291,4294967.191,3.3.3.3,0.0.0.0,0,0,0,0,0,0,0,0,0,-\n",
   "T HEADER v.10 (1 flow) seq 5\nT from 192.0.2.9 started 0s.100 finish 7w17h2m47s.291 proto 0 3.3.3.3:0 > 0.0.0.0:0 0 packets 0 octets\n",
   ""},
  {"short",
   "00050001",
   "",
   "",
   "Short packet received: 4 < 16\n"},
  {"v7",
   "00070001000000000000000000000000",
   "",
   "",
   "Unsupported netflow version 7\n"},
  {"v5short",
   "00050003000000016553f1000000000000000007000000000a0000010a000002000000000001000200000004000000b8000000050000000904060016001b0610fde9fdea18180000",
   "",
   "",
   "Short Netflow v.5 packet: 72 < 168\n"},
  {"v9bad",
   "00090001000186a06553f10000000003000000000000000c0136000500080004",
   "",
   "",
   "Malformed NetFlow v.9 packet\n"},
};

std::vector<std::uint8_t>
from_hex (const char *hex) {
  std::vector<std::uint8_t> out;
  for (const char *p = hex; p[0] != '\0' && p[1] != '\0'; p += 2) {
    const char pair[3] = {p[0], p[1], '\0'};
    out.push_back (static_cast<std::uint8_t> (std::strtoul (pair, nullptr, 16)));
  }
  return out;
}

const GoldenCase &
golden (const std::string &name) {
  for (const GoldenCase &c : kGolden)
    if (name == c.name)
      return c;
  assert (false);
  return kGolden[0];
}

std::string
join_lines (const std::vector<std::string> &lines, std::size_t skip = 0) {
  std::string s;
  for (const std::string &l : lines)
    s += l.substr (skip) + "\n";
  return s;
}

void
test_golden_outputs_are_those_of_the_python_collector () {
  CollectorDecoder csv_decoder, text_decoder;
  for (const GoldenCase &c : kGolden) {
    const std::vector<std::uint8_t> data = from_hex (c.hex);
    std::vector<std::string> rows;
    for (const CollectorFlow &f : csv_decoder.feed (data, "192.0.2.9"))
      rows.push_back (csv_row (f));
    const CollectorText text = datagram_to_text (text_decoder, data, "192.0.2.9", [] { return std::string ("T"); });
    if (join_lines (rows) != c.csv || join_lines (text.out) != c.text || join_lines (text.err, 2) != c.notes) {
      std::fprintf (stderr, "case %s\n csv:  %s\n text: %s\n err:  %s\n", c.name, join_lines (rows).c_str(), join_lines (text.out).c_str(), join_lines (text.err, 2).c_str());
      assert (false);
    }
  }
}

void
test_header_of_a_dropped_datagram_is_empty () {
  CollectorDecoder d;
  assert (d.feed (from_hex ("00050001"), "x").empty());
  assert (!d.header());
  assert (d.notes().size() == 1);
  d.feed (from_hex (golden ("v5").hex), "x");
  assert (d.header() && d.header()->version == 5 && d.header()->seq == 7u);
  assert (d.notes().empty());
}

void
test_uptime_text () {
  assert (format_uptime (0) == "0s.000");
  assert (format_uptime (999) == "0s.999");
  assert (format_uptime (1000) == "1s.000");
  assert (format_uptime (60000) == "1m0s.000");
  assert (format_uptime (3600000) == "1h0s.000");
  assert (format_uptime (86400000) == "1d0s.000");
  assert (format_uptime (93784567) == "1d2h3m4s.567");
  assert (format_uptime (604800000) == "1w0s.000");
  assert (format_uptime (31449600000ULL) == "1y0s.000");
  assert (format_uptime (94435200001ULL) == "3y1d0s.001");
}

void
test_ipv6_text () {
  const struct {
    const char *in;
    const char *out;
  } cases[] = {{"00000000000000000000000000000000", "::"},
               {"00000000000000000000000000000001", "::1"},
               {"00010000000000000000000000000000", "1::"},
               {"20010db8000000000000000000000001", "2001:db8::1"},
               {"00010000000000020000000000000003", "1:0:0:2::3"},
               {"20010db8000000000001000000000001", "2001:db8::1:0:0:1"},
               {"00000000000000000000ffff01020304", "::ffff:102:304"},
               {"00010002000300040005000600070008", "1:2:3:4:5:6:7:8"},
               {"00000001000200030004000500060007", "0:1:2:3:4:5:6:7"},
               {"00010002000300040005000600070000", "1:2:3:4:5:6:7:0"},
               {"00010000000200030004000500060007", "1:0:2:3:4:5:6:7"}};
  for (const auto &c : cases) {
    const std::vector<std::uint8_t> b = from_hex (c.in);
    assert (format_ipv6 (std::span<const std::uint8_t, 16> (b.data(), 16)) == c.out);
  }
}

void
test_utc_text () {
  assert (format_utc (0) == "1970-01-01 00:00:00.000");
  assert (format_utc (1700000000123LL) == "2023-11-14 22:13:20.123");
  assert (format_utc (-1) == "1969-12-31 23:59:59.999");
  assert (format_utc (253402300799999LL) == "9999-12-31 23:59:59.999");
  assert (format_utc (951782400999LL) == "2000-02-29 00:00:00.999");
}

void
test_templates_belong_to_the_exporter () {
  CollectorDecoder d;
  const auto first = d.feed (from_hex (golden ("v9").hex), "192.0.2.9");
  assert (first.size() == 2);
  assert (d.notes().size() == 1);  // the data set of a template that is not known
  // The data of the template follows from the same exporter ...
  assert (d.feed (from_hex (golden ("v9_data_only").hex), "192.0.2.9").size() == 1);
  assert (d.notes().empty());
  // ... but another exporter does not know it.
  assert (d.feed (from_hex (golden ("v9_data_only").hex), "192.0.2.10").empty());
  assert (d.notes().size() == 1);
}

}  // namespace

int
main () {
  setenv ("TZ", "UTC", 1);  // the text of an absolute time is in local time
  tzset();
  test_golden_outputs_are_those_of_the_python_collector();
  test_header_of_a_dropped_datagram_is_empty();
  test_uptime_text();
  test_ipv6_text();
  test_utc_text();
  test_templates_belong_to_the_exporter();
  std::puts ("test_collector: ok");
  return 0;
}
