// Original files: softflowd_collector.c
/**
 * @file softflowd_collector.cpp
 * @brief softflowd_collector+, the flow collector: it prints the NetFlow v1, v5,
 *   v9 and IPFIX flows that arrive on a UDP port, as CSV or with -t as the
 *   text lines of collector.pl. See collector.hpp for the decoder.
 *
 * @original softflowd_collector.c (main()).
 */
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>

#include <getopt.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "softflowd_cpp/collector.hpp"

namespace {

/// Set by the signal handlers: stop the loop.
volatile std::sig_atomic_t g_stop_requested = 0;

/**
 * @brief Print the command line usage.
 * @param fp Where to print it.
 * @original usage().
 */
void
usage (std::FILE *fp) {
  std::fputs ("Usage: softflowd_collector+ [-p port] [-b address] [-4 | -6] [-t]\n"
              "Print NetFlow v1, v5, v9 and IPFIX flows received on a UDP port (CSV with\n"
              "the column names of nfdump; with -t the lines of collector.pl).\n"
              "  -p, --port port      UDP port to listen on (default: 2055)\n"
              "  -b, --bind address   address to listen on (default: 127.0.0.1, or ::1 with -6)\n"
              "  -4, --ipv4           listen on IPv4 (the default)\n"
              "  -6, --ipv6           listen on IPv6\n"
              "  -t, --text           print the text lines of collector.pl instead of CSV\n"
              "                       (errors go to standard error)\n"
              "  -h, --help           show this help message and exit\n",
              fp);
}

/**
 * @brief The handler of SIGINT and SIGTERM: leave the loop.
 * @param sig The signal.
 * @original on_signal().
 */
void
on_signal (int sig) {
  (void) sig;
  g_stop_requested = 1;
}

/**
 * @brief Print lines, each with a newline.
 * @param fp Where to print them.
 * @param lines The lines.
 */
void
put_lines (std::FILE *fp, const std::vector<std::string> &lines) {
  for (const std::string &line : lines) {
    std::fputs (line.c_str(), fp);
    std::fputc ('\n', fp);
  }
}

}  // namespace

/**
 * @brief Run the collector.
 * @param argc The number of arguments.
 * @param argv The arguments.
 * @return The exit status.
 * @original main().
 */
int
main (int argc, char **argv) {
  static const struct option longopts[] = {
    {"port", required_argument, nullptr, 'p'},
    {"bind", required_argument, nullptr, 'b'},
    {"ipv4", no_argument, nullptr, '4'},
    {"ipv6", no_argument, nullptr, '6'},
    {"text", no_argument, nullptr, 't'},
    {"help", no_argument, nullptr, 'h'},
    {nullptr, 0, nullptr, 0}};
  std::string bind_arg, port = "2055";
  bool ipv4 = false, ipv6 = false, text = false;
  int c;

  while ((c = getopt_long (argc, argv, "p:b:46th", longopts, nullptr)) != -1) {
    switch (c) {
      case 'p': {
        char *end = nullptr;
        const long portnum = std::strtol (optarg, &end, 10);
        if (*optarg == '\0' || *end != '\0' || portnum < 0 || portnum > 65535) {
          std::fprintf (stderr, "softflowd_collector+: invalid port: '%s'\n", optarg);
          return 2;
        }
        port = std::to_string (portnum);
        break;
      }
      case 'b':
        bind_arg = optarg;
        break;
      case '4':
        ipv4 = true;
        break;
      case '6':
        ipv6 = true;
        break;
      case 't':
        text = true;
        break;
      case 'h':
        usage (stdout);
        return 0;
      default:
        usage (stderr);
        return 2;
    }
  }
  if (optind != argc) {
    usage (stderr);
    return 2;
  }
  if (ipv4 && ipv6) {
    std::fprintf (stderr, "softflowd_collector+: The -4 and -6 are mutually exclusive\n");
    return 2;
  }
  if (bind_arg.empty())
    bind_arg = ipv6 ? "::1" : "127.0.0.1";

  struct addrinfo hints;
  struct addrinfo *res = nullptr;
  std::memset (&hints, 0, sizeof (hints));
  hints.ai_family = bind_arg.find (':') != std::string::npos ? AF_INET6 : AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  hints.ai_flags = AI_PASSIVE;
  if ((c = getaddrinfo (bind_arg.c_str(), port.c_str(), &hints, &res)) != 0) {
    std::fprintf (stderr, "softflowd_collector+: %s: %s\n", bind_arg.c_str(), gai_strerror (c));
    return 1;
  }
  const int fd = socket (res->ai_family, res->ai_socktype, res->ai_protocol);
  if (fd == -1) {
    std::fprintf (stderr, "softflowd_collector+: socket: %s\n", std::strerror (errno));
    return 1;
  }
  const int rcvbuf = 4 << 20;
  (void) setsockopt (fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof (rcvbuf));
  // Wake up twice a second, to see that a signal has asked to stop.
  const struct timeval tv = {0, 500000};
  (void) setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof (tv));
  if (bind (fd, res->ai_addr, res->ai_addrlen) == -1) {
    std::fprintf (stderr, "softflowd_collector+: bind %s port %s: %s\n", bind_arg.c_str(), port.c_str(), std::strerror (errno));
    return 1;
  }
  freeaddrinfo (res);

  struct sigaction sa;
  std::memset (&sa, 0, sizeof (sa));
  sa.sa_handler = on_signal;  // without SA_RESTART: recvfrom() is interrupted
  sigemptyset (&sa.sa_mask);
  sigaction (SIGINT, &sa, nullptr);
  sigaction (SIGTERM, &sa, nullptr);

  softflowd_cpp::CollectorDecoder decoder;
  static std::array<std::uint8_t, 65535> buf;
  if (!text) {
    std::puts (softflowd_cpp::kCollectorCsvHeader);
    std::fflush (stdout);
  }
  while (!g_stop_requested) {
    struct sockaddr_storage from;
    socklen_t fromlen = sizeof (from);
    char exporter[64];
    const ssize_t n = recvfrom (fd, buf.data(), buf.size(), 0, reinterpret_cast<struct sockaddr *> (&from), &fromlen);

    if (n < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
        continue;
      std::fprintf (stderr, "softflowd_collector+: recvfrom: %s\n", std::strerror (errno));
      return 1;
    }
    if (from.ss_family == AF_INET6)
      inet_ntop (AF_INET6, &reinterpret_cast<struct sockaddr_in6 *> (&from)->sin6_addr, exporter, sizeof (exporter));
    else
      inet_ntop (AF_INET, &reinterpret_cast<struct sockaddr_in *> (&from)->sin_addr, exporter, sizeof (exporter));
    const std::span<const std::uint8_t> data (buf.data(), static_cast<std::size_t> (n));
    if (text) {
      const softflowd_cpp::CollectorText lines = softflowd_cpp::datagram_to_text (decoder, data, exporter);
      put_lines (stderr, lines.err);
      put_lines (stdout, lines.out);
    } else {
      for (const softflowd_cpp::CollectorFlow &flow : decoder.feed (data, exporter)) {
        std::puts (softflowd_cpp::csv_row (flow).c_str());
      }
    }
    std::fflush (stdout);
  }
  return 0;
}
