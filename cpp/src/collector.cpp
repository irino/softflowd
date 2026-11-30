// Original files: softflowd_collector.c
#include "softflowd_cpp/collector.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <ctime>
#include <limits>

namespace softflowd_cpp {

namespace {

/// @name Field types shared by NetFlow v9 and IPFIX (RFC 3954 and the IANA IPFIX registry); only the ones that are mapped to a CSV column.
/// @{
constexpr std::uint16_t kTOctets = 1;          ///< octetDeltaCount.
constexpr std::uint16_t kTPackets = 2;         ///< packetDeltaCount.
constexpr std::uint16_t kTProto = 4;           ///< protocolIdentifier.
constexpr std::uint16_t kTTos = 5;             ///< ipClassOfService.
constexpr std::uint16_t kTTcpFlags = 6;        ///< tcpControlBits.
constexpr std::uint16_t kTSport = 7;           ///< sourceTransportPort.
constexpr std::uint16_t kTSrc4 = 8;            ///< sourceIPv4Address.
constexpr std::uint16_t kTInput = 10;          ///< ingressInterface.
constexpr std::uint16_t kTDport = 11;          ///< destinationTransportPort.
constexpr std::uint16_t kTDst4 = 12;           ///< destinationIPv4Address.
constexpr std::uint16_t kTOutput = 14;         ///< egressInterface.
constexpr std::uint16_t kTLast = 21;           ///< flowEndSysUpTime.
constexpr std::uint16_t kTFirst = 22;          ///< flowStartSysUpTime.
constexpr std::uint16_t kTSrc6 = 27;           ///< sourceIPv6Address.
constexpr std::uint16_t kTDst6 = 28;           ///< destinationIPv6Address.
constexpr std::uint16_t kTIcmp4 = 32;          ///< icmpTypeCodeIPv4.
constexpr std::uint16_t kTIcmp6 = 139;         ///< icmpTypeCodeIPv6.
constexpr std::uint16_t kTFlowStartMs = 152;   ///< flowStartMilliseconds.
constexpr std::uint16_t kTFlowEndMs = 153;     ///< flowEndMilliseconds.
constexpr std::uint16_t kTSystemInitMs = 160;  ///< systemInitTimeMilliseconds.
/// @}

/// The length of a variable length field in a template (RFC 7011).
constexpr std::uint16_t kVariableLen = 0xFFFF;
/// The earliest time (in ms) that is shown: year 1.
constexpr std::int64_t kMsMin = -62135596800000LL;
/// The latest time (in ms) that is shown: year 9999.
constexpr std::int64_t kMsMax = 253402300799999LL;

/// A datagram that is dropped; the note says why.
struct Dropped {};
/// A datagram that cannot be read.
struct Malformed {};

/**
 * @brief Read a big-endian 16 bit number.
 * @param p Where it is.
 * @return The number.
 * @original be16().
 */
std::uint16_t
be16 (const std::uint8_t *p) noexcept {
  return static_cast<std::uint16_t> ((p[0] << 8) | p[1]);
}

/**
 * @brief Read a big-endian 32 bit number.
 * @param p Where it is.
 * @return The number.
 * @original be32().
 */
std::uint32_t
be32 (const std::uint8_t *p) noexcept {
  return (static_cast<std::uint32_t> (p[0]) << 24) | (static_cast<std::uint32_t> (p[1]) << 16) | (static_cast<std::uint32_t> (p[2]) << 8) | p[3];
}

/**
 * @brief Read a big-endian 64 bit number.
 * @param p Where it is.
 * @return The number.
 * @original be64().
 */
std::uint64_t
be64 (const std::uint8_t *p) noexcept {
  return (static_cast<std::uint64_t> (be32 (p)) << 32) | be32 (p + 4);
}

/**
 * @brief Read a big-endian number of up to 8 octets.
 * @param value The octets.
 * @return The number.
 * @original be_n().
 */
std::uint64_t
be_n (std::span<const std::uint8_t> value) noexcept {
  std::uint64_t v = 0;
  for (const std::uint8_t b : value)
    v = (v << 8) | b;
  return v;
}

/**
 * @brief Make the text of an IPv4 address.
 * @param b The four octets.
 * @return The text.
 * @original format_ipv4().
 */
std::string
format_ipv4 (const std::uint8_t *b) {
  return std::to_string (b[0]) + "." + std::to_string (b[1]) + "." + std::to_string (b[2]) + "." + std::to_string (b[3]);
}

/**
 * @brief Make the text of a raw field value: a number of up to 8 octets in
 *   decimal, longer values in hex.
 * @param value The octets.
 * @return The text.
 * @original raw_value().
 */
std::string
raw_value (std::span<const std::uint8_t> value) {
  if (value.size() <= 8)
    return std::to_string (be_n (value));
  static const char digits[] = "0123456789abcdef";
  std::string s;
  s.reserve (value.size() * 2);
  for (const std::uint8_t b : value) {
    s.push_back (digits[b >> 4]);
    s.push_back (digits[b & 15]);
  }
  return s;
}

/**
 * @brief Divide, rounding down.
 * @param a The dividend.
 * @param b The divisor.
 * @return The quotient.
 * @original floor_div().
 */
std::int64_t
floor_div (std::int64_t a, std::int64_t b) noexcept {
  std::int64_t q = a / b;
  if ((a % b != 0) && ((a < 0) != (b < 0)))
    q--;
  return q;
}

/**
 * @brief Set a start or end time from a number of ms, if it can be shown.
 * @param dst The time.
 * @param v The number of ms.
 * @original set_time_u64(), set_time_i64().
 */
void
set_time (std::optional<std::int64_t> &dst, std::int64_t v) {
  if (v >= kMsMin && v <= kMsMax)
    dst = v;
  else
    dst.reset();
}

/**
 * @brief Set a start or end time from an unsigned number of ms, if it can be shown.
 * @param dst The time.
 * @param v The number of ms.
 * @original set_time_u64().
 */
void
set_time_u64 (std::optional<std::int64_t> &dst, std::uint64_t v) {
  if (v <= static_cast<std::uint64_t> (kMsMax))
    dst = static_cast<std::int64_t> (v);
  else
    dst.reset();
}

}  // namespace

std::string
format_ipv6 (std::span<const std::uint8_t, 16> bytes) {
  std::array<unsigned, 8> groups{};
  int start = -1, len = 0, best_start = -1, best_len = 0;

  for (std::size_t i = 0; i < 8; i++)
    groups[i] = static_cast<unsigned> ((bytes[2 * i] << 8) | bytes[2 * i + 1]);
  for (int i = 0; i < 8; i++) {
    if (groups[static_cast<std::size_t> (i)] == 0) {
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
  std::string out;
  for (int i = 0; i < 8; i++) {
    if (best_start >= 0 && i >= best_start && i < best_start + best_len) {
      if (i == best_start) {
        if (i == 0)
          out.push_back (':');
        out.push_back (':');
      }
      continue;
    }
    char buf[8];
    std::snprintf (buf, sizeof (buf), "%x", groups[static_cast<std::size_t> (i)]);
    out += buf;
    if (i != 7)
      out.push_back (':');
  }
  return out;
}

std::string
format_utc (std::int64_t ms) {
  const std::int64_t secs = floor_div (ms, 1000), days = floor_div (secs, 86400);
  const std::int64_t rem = secs - days * 86400;

  // Civil date from the days since 1970-01-01 (H. Hinnant's algorithm).
  const std::int64_t z = days + 719468;
  const std::int64_t era = floor_div (z, 146097);
  const std::int64_t doe = z - era * 146097;
  const std::int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  std::int64_t y = yoe + era * 400;
  const std::int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  const std::int64_t mp = (5 * doy + 2) / 153;
  const std::int64_t d = doy - (153 * mp + 2) / 5 + 1;
  const std::int64_t m = mp < 10 ? mp + 3 : mp - 9;
  if (m <= 2)
    y++;
  char buf[64];
  std::snprintf (buf, sizeof (buf), "%04d-%02d-%02d %02d:%02d:%02d.%03d", static_cast<int> (y), static_cast<int> (m), static_cast<int> (d), static_cast<int> (rem / 3600), static_cast<int> (rem % 3600 / 60), static_cast<int> (rem % 60), static_cast<int> (ms - secs * 1000));
  return buf;
}

std::string
csv_row (const CollectorFlow &flow) {
  std::string row = flow.first_ms ? format_utc (*flow.first_ms) : "-";
  row += ',';
  row += flow.last_ms ? format_utc (*flow.last_ms) : "-";
  row += ',';
  if (flow.first_ms && flow.last_ms) {
    const std::int64_t diff = *flow.last_ms - *flow.first_ms;
    const std::uint64_t a = diff < 0 ? std::uint64_t{0} - static_cast<std::uint64_t> (diff) : static_cast<std::uint64_t> (diff);
    char buf[40];
    std::snprintf (buf, sizeof (buf), "%s%llu.%03llu", diff < 0 ? "-" : "", static_cast<unsigned long long> (a / 1000), static_cast<unsigned long long> (a % 1000));
    row += buf;
  } else {
    row += '-';
  }
  for (const std::string &s : {flow.sa, flow.da}) {
    row += ',';
    row += s;
  }
  for (const std::uint64_t v : {flow.sp, flow.dp, flow.pr, flow.flg, flow.stos, flow.ipkt, flow.ibyt, flow.in, flow.out}) {
    row += ',';
    row += std::to_string (v);
  }
  row += ',';
  if (flow.extra.empty())
    row += '-';
  bool first = true;
  for (const auto &[key, val] : flow.extra) {
    if (!first)
      row += ';';
    first = false;
    row += key + "=" + val;
  }
  return row;
}

std::string
format_uptime (std::uint64_t ms) {
  static constexpr struct {
    char unit;
    std::uint64_t size;
  } units[] = {{'m', 60}, {'h', 24}, {'d', 7}, {'w', 52}};
  std::uint64_t t = ms / 1000;
  char buf[32];
  std::snprintf (buf, sizeof (buf), "%llus.%03llu", static_cast<unsigned long long> (t % 60), static_cast<unsigned long long> (ms % 1000));
  std::string out = buf;
  t /= 60;
  for (const auto &u : units) {
    const std::uint64_t part = t % u.size;
    if (part)
      out = std::to_string (part) + u.unit + out;
    t /= u.size;
  }
  if (t)
    out = std::to_string (t) + "y" + out;
  return out;
}

std::string
text_timestamp () {
  const std::time_t now = std::time (nullptr);
  std::tm tm{};
  char buf[40];
  if (localtime_r (&now, &tm) == nullptr || std::strftime (buf, sizeof (buf), "%Y-%m-%dT%H:%M:%S", &tm) == 0)
    return "-";
  return buf;
}

namespace {

/**
 * @brief Make the text of the start or the end of a flow for -t: the uptime as
 *   collector.pl prints it, the local time when the exporter sends absolute
 *   times, "-" without a time.
 * @param up The time in ms of the uptime, if the exporter sent one.
 * @param ms The time in ms since the epoch, if it is known.
 * @return The text.
 * @original format_text_time().
 */
std::string
text_time (const std::optional<std::uint64_t> &up, const std::optional<std::int64_t> &ms) {
  if (up)
    return format_uptime (*up);
  if (!ms)
    return "-";
  const std::int64_t whole = floor_div (*ms, 1000);
  const std::time_t secs = static_cast<std::time_t> (whole);
  std::tm tm{};
  char buf[40];
  if (localtime_r (&secs, &tm) == nullptr || std::strftime (buf, sizeof (buf), "%Y-%m-%dT%H:%M:%S", &tm) == 0)
    return "-";
  char out[64];
  std::snprintf (out, sizeof (out), "%s.%03d", buf, static_cast<int> (*ms - whole * 1000));
  return out;
}

/**
 * @brief Make an address and a port: "[addr]:port" for IPv6.
 * @param addr The address.
 * @param port The port.
 * @return The text.
 * @original format_endpoint().
 */
std::string
endpoint (const std::string &addr, std::uint64_t port) {
  if (addr.find (':') != std::string::npos)
    return "[" + addr + "]:" + std::to_string (port);
  return addr + ":" + std::to_string (port);
}

}  // namespace

CollectorText
datagram_to_text (CollectorDecoder &decoder, std::span<const std::uint8_t> data, const std::string &exporter, const std::function<std::string()> &stamp) {
  CollectorText text;
  const std::vector<CollectorFlow> flows = decoder.feed (data, exporter);
  for (const std::string &note : decoder.notes())
    text.err.push_back (stamp() + " " + note);
  if (!decoder.header())
    return text;
  std::string line = stamp() + " HEADER v." + std::to_string (decoder.header()->version) + " (" + std::to_string (flows.size()) + " flow" + (flows.size() == 1 ? "" : "s") + ")";
  if (decoder.header()->seq)
    line += " seq " + std::to_string (*decoder.header()->seq);
  text.out.push_back (line);
  for (const CollectorFlow &f : flows) {
    text.out.push_back (stamp() + " from " + exporter + " started " + text_time (f.first_up, f.first_ms) + " finish " + text_time (f.last_up, f.last_ms) + " proto " + std::to_string (f.pr) + " " + endpoint (f.sa, f.sp) + " > " + endpoint (f.da, f.dp) + " " + std::to_string (f.ipkt) + " packets " + std::to_string (f.ibyt) + " octets");
  }
  return text;
}

std::vector<CollectorFlow>
CollectorDecoder::feed (std::span<const std::uint8_t> data, const std::string &exporter) {
  notes_.clear();
  header_.reset();
  if (data.size() < 16) {  // shorter than the header of any version
    notes_.push_back ("Short packet received: " + std::to_string (data.size()) + " < 16");
    return {};
  }
  const int version = be16 (data.data());
  std::vector<CollectorFlow> flows;
  try {
    switch (version) {
      case 1:
      case 5:
        decode_fixed (data, version, flows);
        break;
      case 9:
        decode_v9 (data, exporter, flows);
        break;
      case 10:
        decode_ipfix (data, exporter, flows);
        break;
      default:
        notes_.push_back ("Unsupported netflow version " + std::to_string (version));
        return {};
    }
  } catch (const Dropped &) {
    header_.reset();
    return {};
  } catch (const Malformed &) {
    notes_.push_back ("Malformed NetFlow v." + std::to_string (version) + " packet");
    header_.reset();
    return {};
  }
  return flows;
}

void
CollectorDecoder::decode_fixed (std::span<const std::uint8_t> data, int version, std::vector<CollectorFlow> &out) {
  const std::size_t hdr_len = version == 1 ? 16 : 24;
  const std::size_t count = be16 (data.data() + 2);
  const std::uint32_t uptime = be32 (data.data() + 4), secs = be32 (data.data() + 8), nsecs = be32 (data.data() + 12);
  const std::size_t need = hdr_len + count * 48;

  if (data.size() < need) {
    notes_.push_back ("Short Netflow v." + std::to_string (version) + " packet: " + std::to_string (data.size()) + " < " + std::to_string (need));
    throw Dropped{};
  }
  header_ = CollectorHeader{version, version == 5 ? std::optional<std::uint32_t>{be32 (data.data() + 16)} : std::nullopt};
  const std::int64_t base = static_cast<std::int64_t> (secs) * 1000 + nsecs / 1000000;
  for (std::size_t i = 0; i < count; i++) {
    const std::uint8_t *rec = data.data() + hdr_len + i * 48;
    CollectorFlow f;
    const std::uint32_t first = be32 (rec + 24), last = be32 (rec + 28);

    f.sa = format_ipv4 (rec);
    f.da = format_ipv4 (rec + 4);
    f.sp = be16 (rec + 32);
    f.dp = be16 (rec + 34);
    f.ipkt = be32 (rec + 16);
    f.ibyt = be32 (rec + 20);
    f.in = be16 (rec + 12);
    f.out = be16 (rec + 14);
    if (version == 1) {
      f.pr = rec[38];
      f.stos = rec[39];
      f.flg = rec[40];
    } else {
      f.flg = rec[37];
      f.pr = rec[38];
      f.stos = rec[39];
      f.extra["src_as"] = std::to_string (be16 (rec + 40));
      f.extra["dst_as"] = std::to_string (be16 (rec + 42));
      f.extra["src_mask"] = std::to_string (rec[44]);
      f.extra["dst_mask"] = std::to_string (rec[45]);
    }
    f.extra["nexthop"] = format_ipv4 (rec + 8);
    set_time (f.first_ms, base - static_cast<std::int64_t> (static_cast<std::uint32_t> (uptime - first)));
    set_time (f.last_ms, base - static_cast<std::int64_t> (static_cast<std::uint32_t> (uptime - last)));
    f.first_up = first;
    f.last_up = last;
    out.push_back (std::move (f));
  }
}

CollectorFlow
CollectorDecoder::flow_from_fields (const std::vector<RawField> &rec, const TimeContext &tc) {
  CollectorFlow f;
  bool have_icmp = false;
  std::uint64_t icmp = 0;
  std::optional<std::uint64_t> first, last;

  for (const RawField &field : rec) {
    const std::uint16_t t = field.type;
    const std::span<const std::uint8_t> v = field.value;
    const std::size_t len = v.size();

    if ((t == kTSrc4 || t == kTDst4) && len == 4) {
      (t == kTSrc4 ? f.sa : f.da) = format_ipv4 (v.data());
    } else if ((t == kTSrc6 || t == kTDst6) && len == 16) {
      (t == kTSrc6 ? f.sa : f.da) = format_ipv6 (v.first<16>());
    } else if (len <= 8 && (t == kTSport || t == kTDport || t == kTProto || t == kTTcpFlags || t == kTTos || t == kTPackets || t == kTOctets || t == kTInput || t == kTOutput)) {
      const std::uint64_t n = be_n (v);
      switch (t) {
        case kTSport:
          f.sp = n;
          break;
        case kTDport:
          f.dp = n;
          break;
        case kTProto:
          f.pr = n;
          break;
        case kTTcpFlags:
          f.flg = n;
          break;
        case kTTos:
          f.stos = n;
          break;
        case kTPackets:
          f.ipkt = n;
          break;
        case kTOctets:
          f.ibyt = n;
          break;
        case kTInput:
          f.in = n;
          break;
        default:
          f.out = n;
          break;
      }
    } else if ((t == kTIcmp4 || t == kTIcmp6) && len == 2) {
      have_icmp = true;
      icmp = be16 (v.data());
    } else if (t == kTFirst && len == 4) {
      first = be32 (v.data());
    } else if (t == kTLast && len == 4) {
      last = be32 (v.data());
    } else if (t == kTFlowStartMs && len == 8) {
      set_time_u64 (f.first_ms, be64 (v.data()));
    } else if (t == kTFlowEndMs && len == 8) {
      set_time_u64 (f.last_ms, be64 (v.data()));
    } else {
      f.extra["t" + std::to_string (t)] = raw_value (v);
    }
  }
  if (have_icmp && (f.pr == 1 || f.pr == 58))
    f.dp = icmp;  // nfdump shows type * 256 + code here
  else if (have_icmp)
    f.extra["icmp"] = std::to_string (icmp);
  for (int i = 0; i < 2; i++) {
    const std::optional<std::uint64_t> &rel = i == 0 ? first : last;
    std::optional<std::int64_t> &dst = i == 0 ? f.first_ms : f.last_ms;

    if (!rel)
      continue;
    if (tc.sysinit) {
      if (*tc.sysinit > static_cast<std::uint64_t> (std::numeric_limits<std::int64_t>::max()) - *rel)
        dst.reset();
      else
        set_time (dst, static_cast<std::int64_t> (*tc.sysinit + *rel));
    } else if (tc.is_v9) {
      set_time (dst, tc.export_ms - static_cast<std::int64_t> (static_cast<std::uint32_t> (tc.uptime_ms - static_cast<std::uint32_t> (*rel))));
    } else {
      dst.reset();
      f.extra[i == 0 ? "up_first" : "up_last"] = std::to_string (*rel);
    }
  }
  f.first_up = first;
  f.last_up = last;
  return f;
}

void
CollectorDecoder::decode_records (std::span<const std::uint8_t> body, const Template &tmpl, bool is_options, const std::string &exporter, std::uint32_t domain, TimeContext tc, std::vector<CollectorFlow> &out) {
  std::size_t fixed = 0, off = 0;
  bool variable = false;
  const std::size_t blen = body.size();

  for (const Spec &s : tmpl.fields) {
    if (s.len == kVariableLen)
      variable = true;
    else
      fixed += s.len;
  }
  std::vector<RawField> rec (tmpl.fields.size());
  while (off + fixed <= blen && (fixed || variable)) {
    for (std::size_t i = 0; i < tmpl.fields.size(); i++) {
      std::size_t flen = tmpl.fields[i].len;
      if (flen == kVariableLen) {
        if (off >= blen)
          throw Malformed{};
        flen = body[off];
        off++;
        if (flen == 255) {
          if (off + 2 > blen)
            throw Malformed{};
          flen = be16 (body.data() + off);
          off += 2;
        }
      }
      rec[i].type = tmpl.fields[i].type;
      if (off >= blen)
        rec[i].value = body.subspan (blen, 0);
      else
        rec[i].value = body.subspan (off, std::min (flen, blen - off));
      off += flen;
    }
    if (is_options) {
      for (const RawField &field : rec)
        if (field.type == kTSystemInitMs && field.value.size() == 8)
          sysinits_[{exporter, domain}] = be64 (field.value.data());
    } else {
      if (!tc.is_v9) {
        const auto it = sysinits_.find ({exporter, domain});
        tc.sysinit = it != sysinits_.end() ? std::optional<std::uint64_t>{it->second} : std::nullopt;
      }
      out.push_back (flow_from_fields (rec, tc));
    }
  }
}

void
CollectorDecoder::decode_v9_templates (std::span<const std::uint8_t> body, const std::string &exporter, std::uint32_t domain, bool options) {
  const std::size_t blen = body.size();
  std::size_t off = 0;
  while (off + 4 <= blen) {
    std::uint16_t tid;
    std::size_t nspecs, scope_len = 0, opt_len = 0;

    if (options) {
      if (off + 6 > blen)
        throw Malformed{};
      tid = be16 (body.data() + off);
      scope_len = be16 (body.data() + off + 2);
      opt_len = be16 (body.data() + off + 4);
      off += 6;
      nspecs = (scope_len + opt_len) / 4;
    } else {
      tid = be16 (body.data() + off);
      nspecs = be16 (body.data() + off + 2);
      off += 4;
    }
    Template t;
    t.options = options;
    for (std::size_t i = 0; i < nspecs; i++) {
      if (off + 4 * i + 4 > blen)
        throw Malformed{};
      t.fields.push_back (Spec{be16 (body.data() + off + 4 * i), be16 (body.data() + off + 4 * i + 2)});
    }
    off += options ? scope_len + opt_len : 4 * nspecs;
    templates_[{9, exporter, domain, tid}] = std::move (t);
    if (options && off % 4 == 2)
      off += 2;  // trailing padding of the options template set
  }
}

void
CollectorDecoder::decode_v9 (std::span<const std::uint8_t> data, const std::string &exporter, std::vector<CollectorFlow> &out) {
  const std::size_t len = data.size();
  if (len < 20)
    throw Malformed{};
  TimeContext tc;
  const std::uint32_t uptime = be32 (data.data() + 4), secs = be32 (data.data() + 8), domain = be32 (data.data() + 16);
  header_ = CollectorHeader{9, be32 (data.data() + 12)};
  tc.is_v9 = true;
  tc.uptime_ms = uptime;
  tc.export_ms = static_cast<std::int64_t> (secs) * 1000;
  std::size_t off = 20;
  // Flowset lengths are taken as declared; they need not be multiples of 4.
  while (off + 4 <= len) {
    const std::uint16_t fsid = be16 (data.data() + off), flen = be16 (data.data() + off + 2);
    if (flen < 4)
      break;
    const std::size_t blen = off + flen <= len ? static_cast<std::size_t> (flen) - 4 : len - off - 4;
    const std::span<const std::uint8_t> body = data.subspan (off + 4, blen);
    if (fsid == 0 || fsid == 1) {
      decode_v9_templates (body, exporter, domain, fsid == 1);
    } else if (fsid >= 256) {
      const auto it = templates_.find ({9, exporter, domain, fsid});
      if (it == templates_.end())
        notes_.push_back ("No template " + std::to_string (fsid) + " (v.9, domain " + std::to_string (domain) + "): data set dropped");
      else if (!it->second.options)
        decode_records (body, it->second, false, exporter, domain, tc, out);
    }
    off += flen;
  }
}

void
CollectorDecoder::decode_ipfix_templates (std::span<const std::uint8_t> body, const std::string &exporter, std::uint32_t domain, bool options) {
  const std::size_t blen = body.size();
  std::size_t off = 0;
  while (off + 4 <= blen) {
    const std::uint16_t tid = be16 (body.data() + off);
    const std::size_t nfields = be16 (body.data() + off + 2);
    Template t;

    t.options = options;
    off += 4;
    if (options)
      off += 2;  // the number of scope fields; they are ordinary fields
    for (std::size_t i = 0; i < nfields; i++) {
      if (off + 4 > blen)
        throw Malformed{};
      const std::uint16_t ie = be16 (body.data() + off);
      const std::uint16_t flen = be16 (body.data() + off + 2);
      off += 4;
      if (ie & 0x8000)
        off += 4;  // the enterprise number; the field is kept as "type"
      t.fields.push_back (Spec{static_cast<std::uint16_t> (ie & 0x7FFF), flen});
    }
    templates_[{10, exporter, domain, tid}] = std::move (t);
  }
}

void
CollectorDecoder::decode_ipfix (std::span<const std::uint8_t> data, const std::string &exporter, std::vector<CollectorFlow> &out) {
  const std::size_t len = data.size();
  const std::size_t length = be16 (data.data() + 2), end = std::min (length, len);
  const std::uint32_t export_time = be32 (data.data() + 4), domain = be32 (data.data() + 12);
  TimeContext tc;

  header_ = CollectorHeader{10, be32 (data.data() + 8)};
  tc.export_ms = static_cast<std::int64_t> (export_time) * 1000;
  std::size_t off = 16;
  while (off + 4 <= end) {
    const std::uint16_t sid = be16 (data.data() + off), slen = be16 (data.data() + off + 2);
    if (slen < 4)
      break;
    const std::size_t blen = off + slen <= len ? static_cast<std::size_t> (slen) - 4 : len - off - 4;
    const std::span<const std::uint8_t> body = data.subspan (off + 4, blen);
    if (sid == 2 || sid == 3) {
      decode_ipfix_templates (body, exporter, domain, sid == 3);
    } else if (sid >= 256) {
      const auto it = templates_.find ({10, exporter, domain, sid});
      if (it == templates_.end())
        notes_.push_back ("No template " + std::to_string (sid) + " (v.10, domain " + std::to_string (domain) + "): data set dropped");
      else
        decode_records (body, it->second, it->second.options, exporter, domain, tc, out);
    }
    off += slen;
  }
}

}  // namespace softflowd_cpp
