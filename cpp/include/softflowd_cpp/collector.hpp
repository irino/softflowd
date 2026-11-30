/**
 * @file collector.hpp
 * @brief The decoder and the output of the flow collector softflowd_collector+.
 *
 * The collector prints the NetFlow v1, v5, v9 and IPFIX flows that arrive on a
 * UDP port, as CSV with the column names of "nfdump -o csv", or with -t as the
 * text lines of the old collector.pl. It does the same as the Python collector
 * tools/softflowd_collector.py and the C collector softflowd_collector.c, and
 * needs no Python or Perl.
 *
 * @original softflowd_collector.c.
 */
#ifndef SOFTFLOWD_CPP_COLLECTOR_HPP
#define SOFTFLOWD_CPP_COLLECTOR_HPP

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace softflowd_cpp {

/**
 * @brief The header line of the CSV output.
 *
 * @original CSV_HEADER.
 */
inline constexpr const char *kCollectorCsvHeader = "ts,te,td,sa,da,sp,dp,pr,flg,stos,ipkt,ibyt,in,out,x";

/**
 * @brief A flow that the collector decoded.
 *
 * @original struct flow.
 */
struct CollectorFlow {
  std::string sa{"0.0.0.0"};                 ///< Source address.
  std::string da{"0.0.0.0"};                 ///< Destination address.
  std::uint64_t sp{0};                       ///< Source port.
  std::uint64_t dp{0};                       ///< Destination port (ICMP type and code for ICMP).
  std::uint64_t pr{0};                       ///< Protocol.
  std::uint64_t flg{0};                      ///< TCP flags.
  std::uint64_t stos{0};                     ///< Type of service.
  std::uint64_t ipkt{0};                     ///< Packets.
  std::uint64_t ibyt{0};                     ///< Octets.
  std::uint64_t in{0};                       ///< Input interface.
  std::uint64_t out{0};                      ///< Output interface.
  std::optional<std::int64_t> first_ms;      ///< Start, in ms since the epoch, when it is known and can be shown.
  std::optional<std::int64_t> last_ms;       ///< End, in ms since the epoch, when it is known and can be shown.
  std::optional<std::uint64_t> first_up;     ///< Start, in ms of the uptime of the exporter, when it sent one.
  std::optional<std::uint64_t> last_up;      ///< End, in ms of the uptime of the exporter, when it sent one.
  std::map<std::string, std::string> extra;  ///< The names and values of the last column ("x"), in the order of the output.
};

/**
 * @brief What is known of the datagram that was decoded last.
 */
struct CollectorHeader {
  int version{0};                    ///< 1, 5, 9 or 10 (IPFIX).
  std::optional<std::uint32_t> seq;  ///< The sequence number, when the version has one.
};

/**
 * @brief A decoder of NetFlow v1, v5, v9 and IPFIX datagrams; it keeps the
 *   templates of the exporters between the datagrams.
 *
 * After feed(), notes() holds why a datagram or a data set was dropped (the
 * messages of collector.pl), and header() the version and the sequence number
 * of the datagram (empty when it was dropped).
 *
 * @original struct decoder, decoder_feed().
 */
class CollectorDecoder {
public:
  /**
   * @brief Decode one datagram.
   *
   * @param data The datagram.
   * @param exporter The address that sent it, as text.
   * @return The flows. It is empty when the datagram is dropped, and also
   *   when a data set of a datagram is malformed.
   *
   * @original decoder_feed().
   */
  std::vector<CollectorFlow>
  feed (std::span<const std::uint8_t> data, const std::string &exporter);

  /**
   * @brief The reasons why a datagram or a data set of the last datagram was dropped.
   * @return The messages, in the order in which they came up.
   */
  const std::vector<std::string> &
  notes () const noexcept {
    return notes_;
  }

  /**
   * @brief The version and the sequence number of the last datagram.
   * @return Empty when the last datagram was dropped.
   */
  const std::optional<CollectorHeader> &
  header () const noexcept {
    return header_;
  }

private:
  /** @brief The type and the length of a field of a template. */
  struct Spec {
    std::uint16_t type;  ///< The type of the field.
    std::uint16_t len;   ///< Its length; 0xFFFF for a variable length (RFC 7011).
  };
  /** @brief A template, or an options template. */
  struct Template {
    bool options{false};       ///< It is an options template.
    std::vector<Spec> fields;  ///< The fields, in the order of the records.
  };
  /** @brief A field of a data record: the type and the value, which may be cut by the end of the set. */
  struct RawField {
    std::uint16_t type;                   ///< The type of the field.
    std::span<const std::uint8_t> value;  ///< The value.
  };
  /** @brief How the times of a flow are worked out. */
  struct TimeContext {
    bool is_v9{false};                     ///< NetFlow v9: the uptime and the export time are given.
    std::uint32_t uptime_ms{0};            ///< sysUpTime of the v9 header.
    std::int64_t export_ms{0};             ///< The export time, in ms.
    std::optional<std::uint64_t> sysinit;  ///< IPFIX: the systemInitTimeMilliseconds of the exporter.
  };
  /** @brief The key of a template: version, exporter, observation domain and Template ID. */
  using TemplateKey = std::tuple<int, std::string, std::uint32_t, std::uint16_t>;

  /** @brief Decode NetFlow v1 and v5. @original decode_fixed(). */
  void
  decode_fixed (std::span<const std::uint8_t> data, int version, std::vector<CollectorFlow> &out);
  /** @brief Decode NetFlow v9. @original decode_v9(). */
  void
  decode_v9 (std::span<const std::uint8_t> data, const std::string &exporter, std::vector<CollectorFlow> &out);
  /** @brief Read the templates of a NetFlow v9 template flowset. @original decode_v9_templates(). */
  void
  decode_v9_templates (std::span<const std::uint8_t> body, const std::string &exporter, std::uint32_t domain, bool options);
  /** @brief Decode IPFIX. @original decode_ipfix(). */
  void
  decode_ipfix (std::span<const std::uint8_t> data, const std::string &exporter, std::vector<CollectorFlow> &out);
  /** @brief Read the templates of an IPFIX template set. @original decode_ipfix_templates(). */
  void
  decode_ipfix_templates (std::span<const std::uint8_t> body, const std::string &exporter, std::uint32_t domain, bool options);
  /** @brief Split a data set into records; make a flow of each, or note the system init time. @original decode_records(). */
  void
  decode_records (std::span<const std::uint8_t> body, const Template &tmpl, bool is_options, const std::string &exporter, std::uint32_t domain, TimeContext tc, std::vector<CollectorFlow> &out);
  /** @brief Make a flow from the fields of a data record. @original flow_from_fields(). */
  static CollectorFlow
  flow_from_fields (const std::vector<RawField> &rec, const TimeContext &tc);

  std::map<TemplateKey, Template> templates_;                                ///< The templates that are known.
  std::map<std::pair<std::string, std::uint32_t>, std::uint64_t> sysinits_;  ///< systemInitTimeMilliseconds, by exporter and domain.
  std::vector<std::string> notes_;                                           ///< The notes of the last datagram.
  std::optional<CollectorHeader> header_;                                    ///< The header of the last datagram.
};

/**
 * @brief Make the text of an IPv6 address as Python's ipaddress module does (up
 *   to Python 3.12): the longest run of zero groups of two or more is "::"
 *   (the first one when they are equally long), and a mapped IPv4 address is
 *   not shown in dotted form.
 *
 * @param bytes The sixteen octets.
 * @return The text.
 *
 * @original format_ipv6().
 */
std::string
format_ipv6 (std::span<const std::uint8_t, 16> bytes);

/**
 * @brief Make the UTC date and time of a time in ms: "2026-11-29 12:00:00.123".
 *
 * @param ms Milliseconds since the epoch (years 1 to 9999).
 * @return The text.
 *
 * @original format_utc().
 */
std::string
format_utc (std::int64_t ms);

/**
 * @brief Make a line of CSV of a flow (without the newline).
 *
 * @param flow The flow.
 * @return The line.
 *
 * @original print_csv_row().
 */
std::string
csv_row (const CollectorFlow &flow);

/**
 * @brief Make the text of a time in ms as collector.pl does: 1y2w3d4h5m6s.789.
 *
 * The milliseconds and the seconds are always there; a larger unit only when
 * it is not zero. (collector.pl printed the years from the weeks; here they
 * are the years.)
 *
 * @param ms The time in ms.
 * @return The text.
 *
 * @original format_uptime().
 */
std::string
format_uptime (std::uint64_t ms);

/**
 * @brief The local time of now as collector.pl puts it before a line.
 *
 * @return "2026-11-29T12:00:00".
 *
 * @original format_stamp().
 */
std::string
text_timestamp ();

/**
 * @brief The lines of a datagram for -t.
 */
struct CollectorText {
  std::vector<std::string> out;  ///< The lines for the standard output: a HEADER line, then a line for each flow.
  std::vector<std::string> err;  ///< The lines for the standard error: why the datagram, or a data set of it, was dropped.
};

/**
 * @brief Decode a datagram and make its lines as collector.pl prints them.
 *
 * @param decoder The decoder.
 * @param data The datagram.
 * @param exporter The address that sent it, as text.
 * @param stamp Returns the time that starts a line; it is called for each line.
 * @return The lines.
 *
 * @original print_text().
 */
CollectorText
datagram_to_text (CollectorDecoder &decoder, std::span<const std::uint8_t> data, const std::string &exporter, const std::function<std::string()> &stamp = text_timestamp);

}  // namespace softflowd_cpp

#endif
