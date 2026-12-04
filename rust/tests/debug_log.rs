//! The debug messages of `-D` that C has: `ADD FLOW`, `Sending flow packet` and, for NetFlow v9
//! and IPFIX, a line for each flow that is written (`format_flow_brief()`, `sender.c`,
//! `export_common.c`).  The text is that of C.

use std::process::Command;

/// A pcap file of 8 UDP packets from 10.0.0.1 to 10.0.0.2, each with its own source port
/// 2000..2007, at the times 1000, 1002, ... (a time of 1970).
fn pcap_file(tag: &str) -> std::path::PathBuf {
    let mut pcap = Vec::new();
    pcap.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    pcap.extend_from_slice(&2u16.to_le_bytes());
    pcap.extend_from_slice(&4u16.to_le_bytes());
    pcap.extend_from_slice(&0i32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&65535u32.to_le_bytes());
    pcap.extend_from_slice(&1u32.to_le_bytes()); // Ethernet
    for i in 0..8u32 {
        let mut frame = vec![0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01, 0x08, 0x00];
        frame.extend_from_slice(&[0x45, 0, 0, 32, 0, 1, 0, 0, 64, 17, 0, 0]);
        frame.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        frame.extend_from_slice(&(2000 + i as u16).to_be_bytes());
        frame.extend_from_slice(&53u16.to_be_bytes());
        frame.extend_from_slice(&[0, 12, 0, 0, b'a', b'b', b'c', b'd']);
        for field in [
            1000 + 2 * i,
            500_000,
            frame.len() as u32,
            frame.len() as u32,
        ] {
            pcap.extend_from_slice(&field.to_le_bytes());
        }
        pcap.extend_from_slice(&frame);
    }
    let dir =
        std::env::temp_dir().join(format!("rsoftflowd_debug_log_{tag}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("eight.pcap");
    std::fs::write(&path, pcap).unwrap();
    path
}

/// A line `Flow 2/0: r 0 offset ...` (and not `Flow table: ...`).
fn is_flow_line(line: &str) -> bool {
    line.starts_with("Flow ") && !line.starts_with("Flow table")
}

/// The standard error of `rsoftflowd -r` with the pcap file and the options.
fn run(tag: &str, extra: &[&str]) -> Vec<String> {
    let out = Command::new(env!("CARGO_BIN_EXE_rsoftflowd"))
        .arg("-r")
        .arg(pcap_file(tag))
        .args(extra)
        .args(["-n", "127.0.0.1:9"])
        .output()
        .expect("failed to run rsoftflowd");
    String::from_utf8_lossy(&out.stderr)
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
fn test_the_flows_and_the_packets_are_told_with_d() {
    let lines = run("v5", &["-D", "-v", "5"]);
    let added: Vec<&String> = lines
        .iter()
        .filter(|l| l.starts_with("ADD FLOW "))
        .collect();
    assert_eq!(added.len(), 8);
    assert_eq!(
        added[0],
        "ADD FLOW seq:1 [10.0.0.1]:2000 <> [10.0.0.2]:53 proto:17 vlan>:0 vlan<:0  \
         ether:00:00:00:00:00:00 <> 00:00:00:00:00:00 "
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("Sending flow packet len = "))
    );
    // Not a line of NetFlow v5: that has no flow of its own.
    assert!(!lines.iter().any(|l| is_flow_line(l)));
}

#[test]
fn test_ipfix_tells_each_flow_that_is_written() {
    let lines = run("ipfix", &["-D", "-v", "10"]);
    let flows: Vec<&String> = lines.iter().filter(|l| is_flow_line(l)).collect();
    // The set ID 1024 is shown as the host reads the octets of the packet (0x0004 on a little
    // endian host, as C does); the length of the set includes its header.
    assert!(flows.len() >= 8, "{lines:?}");
    let set_id = u16::from_ne_bytes(1024u16.to_be_bytes());
    // A flow of one direction has one record: "Flow 1/0".
    assert!(
        flows[0].starts_with("Flow 1/0: r 0 offset "),
        "{}",
        flows[0]
    );
    assert!(
        flows[0].contains(&format!(" ie {set_id:04x} len ")),
        "{}",
        flows[0]
    );
}

#[test]
fn test_nothing_of_it_without_d() {
    let lines = run("quiet", &["-v", "10"]);
    assert!(!lines.iter().any(|l| {
        l.starts_with("ADD FLOW") || l.starts_with("Sending flow packet") || is_flow_line(l)
    }));
}
