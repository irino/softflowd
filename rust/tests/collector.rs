//! Tests of the decoder and the output of the collector `rsoftflowd_collector`.
//! The expected outputs are those of `tools/softflowd_collector.py`.
use chrono::{Local, TimeZone};
use rsoftflowd::collector::{
    CollectorDecoder, csv_row, datagram_to_text, format_ipv6, format_uptime, format_utc,
};

/// Expected outputs of `tools/softflowd_collector.py` (generated; do not edit by hand): the name,
/// the datagram in hex, the CSV rows, the lines for -t (`T` is the time stamp; `@L<ms>@` is a time
/// in local time) and the lines for the standard error.
const GOLDEN: &[(&str, &str, &str, &str, &str)] = &[
    (
        "v5",
        "00050002000000016553f1000000000000000007000000000a0000010a000002000000000001000200000004000000b8000000050000000904060016001b0610fde9fdea18180000c0000201c63364090a0909090001000200000004000000b8000000000f73140704060016001b0610fde9fdea18180000",
        "2023-09-26 05:10:32.708,2023-09-26 05:10:32.712,0.004,10.0.0.1,10.0.0.2,1030,22,6,27,16,4,184,1,2,dst_as=65002;dst_mask=24;nexthop=0.0.0.0;src_as=65001;src_mask=24\n2023-11-14 22:13:19.999,2023-09-29 05:10:32.710,-4035767.289,192.0.2.1,198.51.100.9,1030,22,6,27,16,4,184,1,2,dst_as=65002;dst_mask=24;nexthop=10.9.9.9;src_as=65001;src_mask=24\n",
        "T HEADER v.5 (2 flows) seq 7\nT from 192.0.2.9 started 0s.005 finish 0s.009 proto 6 10.0.0.1:1030 > 10.0.0.2:22 4 packets 184 octets\nT from 192.0.2.9 started 0s.000 finish 3d0s.007 proto 6 192.0.2.1:1030 > 198.51.100.9:22 4 packets 184 octets\n",
        "",
    ),
    (
        "v1",
        "00010002000000016553f100000000000a0000010a000002000000000001000200000004000000b80000000500000009040600160000060002000000000000000a0000010a000002000000000001000200000004000000b8240c8400240d724804060016000006000200000000000000",
        "2023-09-26 05:10:32.708,2023-09-26 05:10:32.712,0.004,10.0.0.1,10.0.0.2,1030,22,6,2,0,4,184,1,2,nexthop=0.0.0.0\n2023-10-03 05:10:32.703,2023-10-03 05:11:33.703,61.000,10.0.0.1,10.0.0.2,1030,22,6,2,0,4,184,1,2,nexthop=0.0.0.0\n",
        "T HEADER v.1 (2 flows)\nT from 192.0.2.9 started 0s.005 finish 0s.009 proto 6 10.0.0.1:1030 > 10.0.0.2:22 4 packets 184 octets\nT from 192.0.2.9 started 1w0s.000 finish 1w1m1s.000 proto 6 10.0.0.1:1030 > 10.0.0.2:22 4 packets 184 octets\n",
        "",
    ),
    (
        "v9",
        "00090003000186a06553f10000000003000000000000003c012c000d00080004000c000400070002000b00020004000100020004000100040016000400150004000a0002000e00020005000100060001012c004a0a0101010a020202138801bb060000000a000005dc000003e800000fa00003000400180a0101010a020202138801bb060000000a000005dc000003e800000fa0000300040018012d00270a0101010a020202138801bb060000000a000005dc000003e800000fa0000300040018",
        "2023-11-14 22:11:41.000,2023-11-14 22:11:44.000,3.000,10.1.1.1,10.2.2.2,5000,443,6,24,0,10,1500,3,4,-\n2023-11-14 22:11:41.000,2023-11-14 22:11:44.000,3.000,10.1.1.1,10.2.2.2,5000,443,6,24,0,10,1500,3,4,-\n",
        "T HEADER v.9 (2 flows) seq 3\nT from 192.0.2.9 started 1s.000 finish 4s.000 proto 6 10.1.1.1:5000 > 10.2.2.2:443 10 packets 1500 octets\nT from 192.0.2.9 started 1s.000 finish 4s.000 proto 6 10.1.1.1:5000 > 10.2.2.2:443 10 packets 1500 octets\n",
        "No template 301 (v.9, domain 0): data set dropped\n",
    ),
    (
        "v9_data_only",
        "00090001000186a06553f1000000000400000000012c00270a0101010a020202138801bb060000000a000005dc000003e800000fa0000300040018",
        "2023-11-14 22:11:41.000,2023-11-14 22:11:44.000,3.000,10.1.1.1,10.2.2.2,5000,443,6,24,0,10,1500,3,4,-\n",
        "T HEADER v.9 (1 flow) seq 4\nT from 192.0.2.9 started 1s.000 finish 4s.000 proto 6 10.1.1.1:5000 > 10.2.2.2:443 10 packets 1500 octets\n",
        "",
    ),
    (
        "ipfix_sysinit",
        "000a00876553f10000000005000000000002002c0100000900080004000c000400070002000b00020004000100020008000100080016000400150004000300120102000200010090000400a0000801020010000000010000018bcfe540f0010000290a0101010a020202138801bb06000000000000000a00000000000005dc000003e800000fa0",
        "2023-11-14 22:13:11.000,2023-11-14 22:13:14.000,3.000,10.1.1.1,10.2.2.2,5000,443,6,0,0,10,1500,0,0,-\n",
        "T HEADER v.10 (1 flow) seq 5\nT from 192.0.2.9 started 1s.000 finish 4s.000 proto 6 10.1.1.1:5000 > 10.2.2.2:443 10 packets 1500 octets\n",
        "",
    ),
    (
        "ipfix_var",
        "000a00456553f1000000000500000000000200200105000500080004000c000483e80004000030390060ffff00050001010500150101010102020202000000070361626306",
        "-,-,-,1.1.1.1,2.2.2.2,0,0,0,0,6,0,0,0,0,t1000=7;t96=6382179\n",
        "T HEADER v.10 (1 flow) seq 5\nT from 192.0.2.9 started - finish - proto 0 1.1.1.1:0 > 2.2.2.2:0 0 packets 0 octets\n",
        "",
    ),
    (
        "ipfix_v6",
        "000a008e6553f10000000005000000000002001c010a0005001b0010001c0010008b00020004000103e7000c010a0062fe8000000000000000010000000000010001000000000002000000000000000380003a000102030405060708090a0b00000000000000000000ffff0102030400000000000000000000000000000000010001000102030405060708090a0b",
        "-,-,-,fe80::1:0:0:1,1:0:0:2::3,0,32768,58,0,0,0,0,0,0,t999=000102030405060708090a0b\n-,-,-,::ffff:102:304,::,0,256,1,0,0,0,0,0,0,t999=000102030405060708090a0b\n",
        "T HEADER v.10 (2 flows) seq 5\nT from 192.0.2.9 started - finish - proto 58 [fe80::1:0:0:1]:0 > [1:0:0:2::3]:32768 0 packets 0 octets\nT from 192.0.2.9 started - finish - proto 1 [::ffff:102:304]:0 > [::]:256 0 packets 0 octets\n",
        "",
    ),
    (
        "ipfix_abs",
        "000a004a6553f10000000005000000000002001c0103000500080004000c00040098000800990008000700020103001e01010101020202020000018bcfe5687b0000018bcfe56db00009",
        "2023-11-14 22:13:20.123,2023-11-14 22:13:21.456,1.333,1.1.1.1,2.2.2.2,9,0,0,0,0,0,0,0,0,-\n",
        "T HEADER v.10 (1 flow) seq 5\nT from 192.0.2.9 started @L1700000000123@ finish @L1700000001456@ proto 0 1.1.1.1:9 > 2.2.2.2:0 0 packets 0 octets\n",
        "",
    ),
    (
        "ipfix_nosysinit",
        "000a00346553f100000000050000000000020014010b0003000800040016000400150004010b00100303030300000064fffffffb",
        "2023-11-14 22:13:10.100,2024-01-03 15:15:57.291,4294967.191,3.3.3.3,0.0.0.0,0,0,0,0,0,0,0,0,0,-\n",
        "T HEADER v.10 (1 flow) seq 5\nT from 192.0.2.9 started 0s.100 finish 7w17h2m47s.291 proto 0 3.3.3.3:0 > 0.0.0.0:0 0 packets 0 octets\n",
        "",
    ),
    (
        "short",
        "00050001",
        "",
        "",
        "Short packet received: 4 < 16\n",
    ),
    (
        "v7",
        "00070001000000000000000000000000",
        "",
        "",
        "Unsupported netflow version 7\n",
    ),
    (
        "v5short",
        "00050003000000016553f1000000000000000007000000000a0000010a000002000000000001000200000004000000b8000000050000000904060016001b0610fde9fdea18180000",
        "",
        "",
        "Short Netflow v.5 packet: 72 < 168\n",
    ),
    (
        "v9bad",
        "00090001000186a06553f10000000003000000000000000c0136000500080004",
        "",
        "",
        "Malformed NetFlow v.9 packet\n",
    ),
];

fn from_hex(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn golden(name: &str) -> Vec<u8> {
    let (_, hex, ..) = GOLDEN.iter().find(|g| g.0 == name).unwrap();
    from_hex(hex)
}

/// Puts the local time of the markers `@L<ms>@` in place.
fn local_times(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("@L") {
        out.push_str(&rest[..start]);
        let tail = &rest[start + 2..];
        let end = tail.find('@').unwrap();
        let ms: i64 = tail[..end].parse().unwrap();
        let t = Local
            .timestamp_opt(ms.div_euclid(1000), 0)
            .single()
            .unwrap();
        out.push_str(&format!(
            "{}.{:03}",
            t.format("%Y-%m-%dT%H:%M:%S"),
            ms.rem_euclid(1000)
        ));
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

fn lines(lines: &[String], skip: usize) -> String {
    lines.iter().map(|l| format!("{}\n", &l[skip..])).collect()
}

#[test]
fn test_golden_outputs_are_those_of_the_python_collector() {
    let mut csv_decoder = CollectorDecoder::new();
    let mut text_decoder = CollectorDecoder::new();
    for (name, hex, csv, text, notes) in GOLDEN {
        let data = from_hex(hex);
        let rows: Vec<String> = csv_decoder
            .feed(&data, "192.0.2.9")
            .iter()
            .map(csv_row)
            .collect();
        let got = datagram_to_text(&mut text_decoder, &data, "192.0.2.9", &|| "T".to_string());
        assert_eq!(lines(&rows, 0), *csv, "csv of {name}");
        assert_eq!(lines(&got.out, 0), local_times(text), "text of {name}");
        assert_eq!(lines(&got.err, 2), *notes, "notes of {name}");
    }
}

#[test]
fn test_header_of_a_dropped_datagram_is_empty() {
    let mut d = CollectorDecoder::new();
    assert!(d.feed(&from_hex("00050001"), "x").is_empty());
    assert!(d.header().is_none());
    assert_eq!(d.notes().len(), 1);
    d.feed(&golden("v5"), "x");
    let header = d.header().unwrap();
    assert_eq!((header.version, header.seq), (5, Some(7)));
    assert!(d.notes().is_empty());
}

#[test]
fn test_uptime_text() {
    for (ms, text) in [
        (0, "0s.000"),
        (999, "0s.999"),
        (1000, "1s.000"),
        (60000, "1m0s.000"),
        (3_600_000, "1h0s.000"),
        (86_400_000, "1d0s.000"),
        (93_784_567, "1d2h3m4s.567"),
        (604_800_000, "1w0s.000"),
        (31_449_600_000, "1y0s.000"),
        (94_435_200_001, "3y1d0s.001"),
    ] {
        assert_eq!(format_uptime(ms), text);
    }
}

#[test]
fn test_ipv6_text() {
    for (hex, text) in [
        ("00000000000000000000000000000000", "::"),
        ("00000000000000000000000000000001", "::1"),
        ("00010000000000000000000000000000", "1::"),
        ("20010db8000000000000000000000001", "2001:db8::1"),
        ("00010000000000020000000000000003", "1:0:0:2::3"),
        ("20010db8000000000001000000000001", "2001:db8::1:0:0:1"),
        ("00000000000000000000ffff01020304", "::ffff:102:304"),
        ("00010002000300040005000600070008", "1:2:3:4:5:6:7:8"),
        ("00000001000200030004000500060007", "0:1:2:3:4:5:6:7"),
        ("00010002000300040005000600070000", "1:2:3:4:5:6:7:0"),
        ("00010000000200030004000500060007", "1:0:2:3:4:5:6:7"),
    ] {
        let bytes: [u8; 16] = from_hex(hex).try_into().unwrap();
        assert_eq!(format_ipv6(&bytes), text);
    }
}

#[test]
fn test_utc_text() {
    assert_eq!(format_utc(0), "1970-01-01 00:00:00.000");
    assert_eq!(format_utc(1_700_000_000_123), "2023-11-14 22:13:20.123");
    assert_eq!(format_utc(-1), "1969-12-31 23:59:59.999");
    assert_eq!(format_utc(253_402_300_799_999), "9999-12-31 23:59:59.999");
    assert_eq!(format_utc(951_782_400_999), "2000-02-29 00:00:00.999");
}

#[test]
fn test_templates_belong_to_the_exporter() {
    let mut d = CollectorDecoder::new();
    assert_eq!(d.feed(&golden("v9"), "192.0.2.9").len(), 2);
    assert_eq!(d.notes().len(), 1); // the data set of a template that is not known
    // The data of the template follows from the same exporter ...
    assert_eq!(d.feed(&golden("v9_data_only"), "192.0.2.9").len(), 1);
    assert!(d.notes().is_empty());
    // ... but another exporter does not know it.
    assert!(d.feed(&golden("v9_data_only"), "192.0.2.10").is_empty());
    assert_eq!(d.notes().len(), 1);
}
