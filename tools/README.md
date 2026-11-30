# tools/

Test, benchmark and collector tools for softflowd.  The Python scripts use the
standard library only and must be run from (or by the path of) this directory:
they import each other by module name.

## Entry points

| Script | What it does | Same as |
|---|---|---|
| `softflowd_test_suite.py` | One entry point for the three tools below; the first argument selects one. Without a subcommand it runs `compat`. | |
| `softflowd_test.py` | Backward compatibility and variants test suite: builds the C stable / development, C++ and Rust binaries, replays pcaps through two builds (A vs B) and compares the exported flows, the control socket replies, the PSAMP and ntopng exports, and the parity of softflowd+ with softflowd. Optionally measures the daemons (`--gauge-clock`, `--benchmark`, `--callgrind`, `--perf`). `--save-golden DIR` and `--check-golden DIR` only save or compare the datagrams of B (see "Byte for byte step and golden datagrams"). | `softflowd_test_suite.py compat` (alias `test`) |
| `softflowd_bench.py` | Export benchmark: compares the export build variants across pcaps and NetFlow/IPFIX versions with hyperfine (or a plain timing loop), perf and callgrind. | `softflowd_test_suite.py bench` |
| `softflowd_collector.py` | Flow collector: prints the NetFlow v1/v5/v9 and IPFIX flows received on a UDP port, as CSV or (`-t`) as the text lines of `deprecated/collector.pl`. The C, C++ and Rust versions do the same; see "Flow collectors". | `softflowd_test_suite.py collect` |
| `softflowd_test_gate.py` | Quality gate for a pair of builds (the Rust version against C): runs `softflowd_test.py --strict` (and cargo fmt, clippy, test with `--rust-dir`), sorts every reported difference with `gate_expected.json` (accepted, open, unexpected, stale) and checks the entries against `rust/doc/DIFFERENCES-FROM-C.en.md`; the last line is `GATE: PASS` or `GATE: FAIL`. Depends on `softflowd_test.py` (it runs it). | `softflowd_test_suite.py gate` |
| `gate_expected.json` | The differences that the gate accepts or tracks, with their ids in the differences document. | |
| `softflowd_test_fuzz.py` | Garbage packet corpus: mutated copies of `http.cap` and `v6-http.cap` (packets cut to every length, bit flips in the packets, damaged file and record headers) are read with `-r` by C (A) and Rust (B); the exported flow records, the statistics and the exit status must agree and B must not crash. Quick by default (under a minute), `--full` for the whole corpus; `--jobs`, `--seed` and `--keep-failing DIR` (copies the failing pcaps) are also accepted. | `softflowd_test_suite.py fuzz` |
| `gen_usage_rs.py` | Makes `rust/src/usage.txt`, the usage text of the C version, from the output of `softflowd -h` (the program name and the version become `{prog}` and `{version}`). Run it again when the options of C change; the text is that of the default configuration. | |
| `gen_cli_parity_cases.py` | Makes `rust/doc/CLI-PARITY-CASES.md`: the wrong command lines of `PARITY_CLI_ERROR_CASES` run with C and with Rust, with the exit status and the first line of each, and whether the whole output is the same. | |

Each script takes the same options as the subcommand it corresponds to
(`softflowd_test.py -h`, `softflowd_test_suite.py compat -h` and so on).

`softflowd_test_suite.py` was `softflowd_test_collector.py`, which held all of
this in one file.  `softflowd_test.py` is its former `compat`,
`softflowd_bench.py` its former `bench` and `softflowd_collector.py` its former
`collect` (which was also its default; the default is now `compat`).

## Flow collectors

Four collectors print the NetFlow v1, v5, v9 and IPFIX flows that arrive on a UDP port.  The
Python one is the reference; the other three need no Python and no Perl, and print the same.

| Collector | Where | Build |
|---|---|---|
| `softflowd_collector.py` | `tools/` | none |
| `softflowd_collector` (C) | top directory, `softflowd_collector.c` | `make` builds it; `make install` does not install it |
| `softflowd_collector+` (C++) | `cpp/`, `src/collector.cpp` (the decoder and the output) and `src/softflowd_collector.cpp` (`main()`) | CMake target `softflowd_collector+` |
| `rsoftflowd_collector` (Rust) | `rust/`, `src/collector.rs` (the decoder and the output) and `src/bin/rsoftflowd_collector.rs` (`main()`) | `cargo build --release` |

### Command line

```
COLLECTOR [-p PORT] [-b ADDRESS] [-4 | -6] [-t]
```

| Option | Meaning |
|---|---|
| `-p`, `--port` | UDP port to listen on (default 2055). |
| `-b`, `--bind` | Address to listen on (default `127.0.0.1`, or `::1` with `-6`). An address with a colon is an IPv6 address. |
| `-4`, `--ipv4` | Listen on IPv4 (the default). With `-6` it is an error. |
| `-6`, `--ipv6` | Listen on IPv6. |
| `-t`, `--text` | Print the text lines of `deprecated/collector.pl` instead of CSV. |

Stop a collector with SIGINT or SIGTERM.  Each datagram is printed (and flushed) when it
arrives.  A wrong command line ends with status 2.

### CSV (the default)

The first line is the header `ts,te,td,sa,da,sp,dp,pr,flg,stos,ipkt,ibyt,in,out,x`, the column
names of `nfdump -o csv`; then a line for each flow.  `ts` and `te` are the start and the end in
UTC (`2026-11-29 12:00:00.123`), `td` is the duration in seconds with three decimals; they are `-`
when the exporter did not send the time (or it is not a time of the years 1 to 9999).  `x` holds
what has no column of its own, as `name=value` joined with `;` and sorted by name, or `-`: the
fields of v9 and IPFIX that are not mapped (`t<type>`, a number, or hex when longer than 8
octets), the ICMP type and code when the protocol is not ICMP (`icmp`), the times that are
relative to the uptime when the start of the exporter is not known (`up_first`, `up_last`), and for
v1 and v5 the next hop and for v5 the AS numbers and the masks.

### Text (`-t`)

The lines of the old `collector.pl`.  Every line starts with the local time at which it is printed
(`2026-11-29T12:00:00`).  For each datagram that is decoded, a line

```
2026-11-29T12:00:00 HEADER v.5 (2 flows) seq 7
```

(`flow` for one flow; `seq` only for v5, v9 and IPFIX; `v.10` is IPFIX), and a line for each flow:

```
2026-11-29T12:00:00 from 192.0.2.9 started 1s.005 finish 3d0s.007 proto 6 10.0.0.1:1030 > 10.0.0.2:22 4 packets 184 octets
```

`started` and `finish` are the times of the uptime of the exporter, as `1y2w3d4h5m6s.789` (the
milliseconds and the seconds are always there, a larger unit only when it is not zero), or, when the
exporter sends absolute times, the local time (`2026-11-29T12:00:00.123`), or `-`.  An IPv6 address
is written as `[addr]:port`.  A datagram or a data set that is dropped is told on the standard
error, with the same time at the start of the line:

| Line | When |
|---|---|
| `Short packet received: N < 16` | shorter than the header of any version |
| `Unsupported netflow version V` | not 1, 5, 9 or 10 |
| `Short Netflow v.V packet: N < M` | v1 or v5, shorter than its header and records say |
| `Malformed NetFlow v.V packet` | v9 or IPFIX that cannot be read (the flows of that datagram are not printed; the templates that were read stay) |
| `No template T (v.9, domain D): data set dropped` | a data set whose template is not known (`v.10` for IPFIX); the other data sets of the datagram are printed |

### Differences from `deprecated/collector.pl`

`-t` is the text of `collector.pl`, with these changes: v9 and IPFIX are decoded too (with a
`HEADER` line for each datagram, also when it has no flow); IPv6 addresses are shown; the socket
is opened once (`collector.pl` opened a new one for each datagram and lost the datagrams that
arrived in between), and there is no "stop after 5 failures"; the years of the uptime are the
years (`collector.pl` printed the weeks there: `1y1w` for one week); the message for a short v5
datagram says v.5, and "received" is spelled right; `-d` is not there (it did nothing).

### Differences between the four

- The Python collector shows an IPv4 address that is mapped in an IPv6 address (`::ffff:1.2.3.4`)
  as `::ffff:102:304` up to Python 3.12 and as `::ffff:1.2.3.4` from Python 3.13; the C, C++ and
  Rust collectors always show `::ffff:102:304`.
- A time outside the years 1 to 9999 stops the Python collector with an exception; the others
  show `-`.
- The help and the messages for a wrong command line are those of argparse, getopt_long and clap.

`collector_regress.py` checks that the three print what the Python collector prints.

## Modules of the compat suite

These are imported by `softflowd_test.py`; they are not meant to be run.

| Module | Contents |
|---|---|
| `softflowd_test_helper.py` | Helpers shared by the compat suite and the bench (`run_command`, `build_c`, `perf_stat`, `callgrind_profile`, `parse_gauge`, ...), the sample pcaps, the output helpers, and the settings that `compat_main()` sets from the command line (see "Shared state"). |
| `softflowd_test_args.py` | The command line of `softflowd_test.py`: the options and the checks of their combinations. |
| `softflowd_test_build.py` | Builds of the C stable / development, C++ and Rust binaries, with the binary cache. |
| `softflowd_test_measure.py` | The measurements (`--gauge-clock`, `--benchmark`, `--callgrind`, `--perf`): the `-g` counters, the timing, the table and the CSV file. |
| `softflowd_test_verify.py` | The checks of the CLI options, the control socket and the flows that the collector receives. |
| `softflowd_test_psamp.py` | PSAMP checks (`-v psamp` sender and `-R` receiver). Also used by `psamp_regress.py`. |
| `softflowd_test_ntopng.py` | ntopng checks (the ZMQ export of `-v ntopng`). |
| `softflowd_test_parity.py` | Parity checks, part 1: what softflowd+ (C++) and the Rust version must do byte for byte like softflowd (C), offline (exported datagrams, control replies, logs), the live capture on `lo` with `-m` and the stops by signal and control command, and the golden datagrams. |
| `softflowd_test_parity_live.py` | Parity checks, part 2: live capture, daemon, signals, the start order (`parity_start_order`), the values of `-H`, `-t` and `-i` (`parity_strict_options`), the destinations of `-n`, `-l`, `-L` and the options given twice (`parity_destinations`), CLI errors, and the comparison of a pair (`run_single_comparison`). |

## Steps of a pair comparison

`softflowd_test.py` compares pairs A vs B (A is the reference).  The steps that
are printed for a pair, and which pairs get them:

| Step | Check | Pairs |
|---|---|---|
| 1 | CLI options | all |
| 2 | control socket (`softflowctl`) | all (`--skip-ctl` skips it) |
| 3 | exported flows, decoded by nfdump or the built-in collector | all |
| 4 | measurement (`--gauge-clock`, `--benchmark`, `--callgrind`, `--perf`) | all, when one of these is on |
| 5 | PSAMP sender and receiver (`--skip-psamp` skips it) | the pairs of step 6, or `--psamp` |
| 6 | byte for byte: datagrams, control replies, logs, CLI errors, live capture (`--skip-parity` skips it) | `PARITY_PAIRS` in `softflowd_test_parity.py` (`softflowd-static` vs `softflowd`, `softflowd-direct` vs `softflowd`, `softflowd` vs `softflowd+`), or `--strict` |

### Byte for byte step and golden datagrams

Step 6 runs every pcap of the step (`smoke`, `smoke6`, `vlan`, `slow`, `many`,
`loopback`) with A and with B for these option sets (`PARITY_ARGS` in
`softflowd_test_parity.py`): 4 for `-v 1`, 6 for `-v 5`, and for `-v 9` and `-v 10`
3 plain ones and 288 combinations of `-b`, `-H 02:00:00:00:00:01`,
`-T ether|vlan|full`, `-e 192.0.2.1`, `-e 2001:db8::1`, `-s 10`, `-A micro` and
`-x 2`. The runs go on 8 threads, each with its own UDP socket, and the results
are printed in order. All of them are compared datagram by datagram (for IPFIX, differing bytes within a span
of 4 bytes, the process id of the options record, are ignored).

`--save-golden DIR` writes the datagrams that B exports for every one of these
cases into DIR and stops, and `--check-golden DIR` compares B with them and
stops; neither needs `--a`. There is one file per case, named by the case text
with the spaces made underscores (`smoke_-v_10_-a_-b_-T_vlan`), with a hex dump
of every datagram (16 bytes to a line). The `meteringProcessId` of the IPFIX
options record, the process id of the exporter, is set to 0 in both. A file
that no case has is reported as stale. The directory is large, so do not add it
to the repository.

The live checks of step 6 (stops by SIGINT, SIGTERM, `shutdown` and `exit`
with `-m 10`, `-m 100` and the default; the start order; the capture on `lo`)
need root and are SKIPPED without it; the start order check of a daemon that
drops its privileges also needs `/var/empty`.

`--skip-static` and `--skip-direct` leave out the `softflowd-static` and
`softflowd-direct` builds and their pairs.

## Dependencies

An arrow means "imports".  `softflowd_collector.py` and
`softflowd_test_helper.py` import no other file of this directory.

```mermaid
graph TD
    bench --> collector
    bench --> test_helper
    test --> test_helper
    test --> test_measure
    test --> test_args
    test --> test_build
    test --> test_ntopng
    test --> test_parity
    test --> test_parity_live
    test_args --> test_helper
    test_build --> test_helper
    test_measure --> test_helper
    test_measure --> collector
    test_ntopng --> test_helper
    test_parity --> test_helper
    test_parity_live --> test_helper
    test_parity_live --> test_parity
    test_parity_live --> test_psamp
    test_parity_live --> test_measure
    test_parity_live --> test_verify
    test_psamp --> test_helper
    test_psamp --> collector
    test_suite --> bench
    test_suite --> collector
    test_suite --> test
    test_verify --> test_helper
    test_verify --> collector
    test_verify --> test_measure
```

Node names are the file names without `softflowd_` and `.py` (`test` is
`softflowd_test.py`, `test_suite` is `softflowd_test_suite.py`).  The same as a
list:

| File | Imports |
|---|---|
| `softflowd_collector.py` | (none) |
| `softflowd_test_helper.py` | (none) |
| `softflowd_test_args.py` | helper |
| `softflowd_test_build.py` | helper |
| `softflowd_test_ntopng.py` | helper |
| `softflowd_test_parity.py` | helper |
| `softflowd_test_psamp.py` | collector, helper |
| `softflowd_test_measure.py` | collector, helper |
| `softflowd_test_verify.py` | collector, helper, measure |
| `softflowd_test_parity_live.py` | helper, measure, parity, psamp, verify |
| `softflowd_bench.py` | collector, helper |
| `softflowd_test.py` | args, build, helper, measure, ntopng, parity, parity_live |
| `softflowd_test_suite.py` | bench, collector, test |

The names in the right column are shortened in the same way.  There are no
import cycles: the checks (`verify`) use the measurements (`measure`), never the
other way round.

### Shared state

`softflowd_test.py` (`compat_main()`) sets some settings from the command line
at run time: `SUITE_TMP_DIR`, `COLLECTOR_BACKEND`, `PCAP_DIR`, `CACHE_DIR`,
`REBUILD_STABLE`, `REBUILD_DEV`, `REFRESH_PCAP` and `COMPAT_PCAPS` live in
`softflowd_test_helper.py`; `MEASURE` and `BUILD_OPTIMIZED_FOR_MEASURE` live in
`softflowd_test_measure.py`.  Because they change after the import, every other
module reads and writes them through the module (`helper.SUITE_TMP_DIR`,
`measure.MEASURE`), never with `from ... import`: an imported copy would keep
the value that the name had at the import.

## Other files

| File | What it does |
|---|---|
| `psamp_regress.py` | PSAMP regression test of one build, or of two builds against each other, for `send_psamp()` and `recv_psamp()` in `psamp.c`. Imports `softflowd_test_psamp.py` (and through it the helper and the collector). |
| `collector_regress.py` | Regression test of the C, C++ and Rust flow collectors against the Python collector: the same datagrams (exports of softflowd, crafted ones, cut and changed ones) go to each collector, and its CSV, its `-t` output and its error output must be those of the reference. Imports the collector, the helper and `softflowd_test_parity.py` (for the sample pcaps). |
| `gen_ci_smoke_pcap.py` | Generates a tiny deterministic pcap (IPv4 or IPv6). Run as a command (not imported) by the psamp, ntopng, parity and parity_live modules and by the CI. |
| `compare_expiry_stats.sh` | Compares the expiry statistics of the stable softflowd and of this tree on pcaps with a small flow table. |
| `check-bsd-compat.sh` | Compile check on Linux of what the OpenBSD job of the CI sees. |
| `deprecated/collector.pl` | The old Perl collector (NetFlow v1 and v5 only); use one of the collectors of "Flow collectors". |
| `deprecated/benchmark_export.sh` | Wrapper of `softflowd_bench.py` for old command lines. |

## Usage

```
tools/softflowd_test.py [OPTIONS] [PCAP...]        # compat
tools/softflowd_test_suite.py [OPTIONS] [PCAP...]  # the same, compat is the default
tools/softflowd_test_suite.py test [OPTIONS]       # alias of compat
tools/softflowd_bench.py [OPTIONS] PCAP...
tools/softflowd_collector.py [-p PORT] [-b ADDR] [-4 | -6] [-t]
tools/collector_regress.py [--c PATH] [--cpp PATH] [--rust PATH] [--quick]
```

Run any of them with `-h` for the options.
