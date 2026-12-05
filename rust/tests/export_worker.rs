//! `-M` (the export thread, D57): the datagrams and the statistics are the same as without it.
//!
//! The program is run on a file three times: twice without `-M`, and with it.  The process ID
//! (`meteringProcessId` of the option record) is different in every run and is set to zero before
//! the datagrams are compared.  The bytes that still differ between the two runs without `-M`
//! are not compared.

use socket2::{Domain, Socket, Type};
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// A pcap file with `flows` UDP flows of one packet each.
fn write_pcap(path: &str, flows: u32) {
    let mut f = std::fs::File::create(path).unwrap();
    f.write_all(&0xa1b2_c3d4u32.to_le_bytes()).unwrap();
    f.write_all(&2u16.to_le_bytes()).unwrap();
    f.write_all(&4u16.to_le_bytes()).unwrap();
    f.write_all(&[0u8; 8]).unwrap();
    f.write_all(&65535u32.to_le_bytes()).unwrap();
    f.write_all(&1u32.to_le_bytes()).unwrap();
    for i in 0..flows {
        let mut pkt = vec![
            0u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        ];
        pkt.extend_from_slice(&[0x08, 0x00, 0x45, 0, 0, 32, 0, 0, 0x40, 0, 64, 17, 0, 0]);
        pkt.extend_from_slice(&[10, 0, (i >> 8) as u8, i as u8]);
        pkt.extend_from_slice(&[10, 1, 0, 1]);
        pkt.extend_from_slice(&(1024 + (i % 50000) as u16).to_be_bytes());
        pkt.extend_from_slice(&53u16.to_be_bytes());
        pkt.extend_from_slice(&[0, 12, 0, 0]);
        pkt.extend_from_slice(&[1, 2, 3, 4]);
        f.write_all(&(1_600_000_000 + i / 10).to_le_bytes())
            .unwrap();
        f.write_all(&(i % 10).to_le_bytes()).unwrap();
        f.write_all(&(pkt.len() as u32).to_le_bytes()).unwrap();
        f.write_all(&(pkt.len() as u32).to_le_bytes()).unwrap();
        f.write_all(&pkt).unwrap();
    }
}

/// Runs the program on the file; returns the datagrams and the line "Flows exported" of the
/// statistics.
fn run(pcap: &str, extra: &[&str]) -> (Vec<Vec<u8>>, String) {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
    socket.set_recv_buffer_size(8 << 20).unwrap();
    socket
        .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    let socket: UdpSocket = socket.into();
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let port = socket.local_addr().unwrap().port();
    let done = Arc::new(AtomicBool::new(false));
    let reader_done = Arc::clone(&done);
    let reader = std::thread::spawn(move || {
        let mut datagrams = Vec::new();
        let mut buf = vec![0u8; 65535];
        loop {
            match socket.recv(&mut buf) {
                Ok(n) => datagrams.push(buf[..n].to_vec()),
                Err(_) if reader_done.load(Ordering::SeqCst) => break,
                Err(_) => {}
            }
        }
        datagrams
    });
    let out = Command::new(env!("CARGO_BIN_EXE_rsoftflowd"))
        .args([
            "-r",
            pcap,
            "-a",
            "-v",
            "10",
            "-n",
            &format!("127.0.0.1:{port}"),
        ])
        .args(extra)
        .stdin(Stdio::null())
        .output()
        .expect("Failed to execute rsoftflowd");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    done.store(true, Ordering::SeqCst);
    let mut datagrams = reader.join().unwrap();
    for datagram in &mut datagrams {
        zero_process_id(datagram);
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find(|l| l.starts_with("Flows exported"))
        .unwrap_or_default()
        .to_string();
    (datagrams, line)
}

/// The set ID of the option data record of softflowd (`IPFIX_SOFTFLOWD_OPTION_TEMPLATE_ID`).
const OPTION_DATA_SET_ID: u16 = 256;

/// Sets the process ID of the option record to zero.  The record is found through the sets of
/// the message, not by its value: the same bytes can be in the data of a flow.
fn zero_process_id(datagram: &mut [u8]) {
    let mut offset = 16; // the header of the message
    while offset + 8 <= datagram.len() {
        let set_id = u16::from_be_bytes([datagram[offset], datagram[offset + 1]]);
        let length = u16::from_be_bytes([datagram[offset + 2], datagram[offset + 3]]) as usize;
        if set_id == OPTION_DATA_SET_ID {
            // The first field of the record is meteringProcessId (4 octets).
            datagram[offset + 4..offset + 8].fill(0);
        }
        if length < 4 {
            break;
        }
        offset += length;
    }
}

fn differing_bytes(a: &[Vec<u8>], b: &[Vec<u8>]) -> std::collections::BTreeSet<(usize, usize)> {
    let mut set = std::collections::BTreeSet::new();
    for (n, (x, y)) in a.iter().zip(b).enumerate() {
        for (i, (p, q)) in x.iter().zip(y).enumerate() {
            if p != q {
                set.insert((n, i));
            }
        }
    }
    set
}

fn check(flows: u32, extra: &[&str], name: &str) {
    let pcap = format!("/tmp/export_worker_{name}.pcap");
    write_pcap(&pcap, flows);
    let (plain1, stats1) = run(&pcap, extra);
    let (plain2, _) = run(&pcap, extra);
    let mut threaded_args = extra.to_vec();
    threaded_args.push("-M");
    let (threaded, stats_m) = run(&pcap, &threaded_args);
    let _ = std::fs::remove_file(&pcap);

    assert!(
        plain1.len() > 1,
        "{name}: only {} datagram(s)",
        plain1.len()
    );
    assert_eq!(plain1.len(), plain2.len(), "{name}");
    assert_eq!(
        plain1.len(),
        threaded.len(),
        "{name}: the number of datagrams"
    );
    assert_eq!(
        plain1.iter().map(Vec::len).collect::<Vec<_>>(),
        threaded.iter().map(Vec::len).collect::<Vec<_>>(),
        "{name}: the sizes of the datagrams"
    );
    let allowed = differing_bytes(&plain1, &plain2);
    let found = differing_bytes(&plain1, &threaded);
    let unexpected: Vec<_> = found.difference(&allowed).collect();
    let shown: Vec<String> = unexpected
        .iter()
        .take(6)
        .map(|&&(n, i)| {
            format!(
                "datagram {n} byte {i}: plain {:#04x}, plain again {:#04x}, -M {:#04x}",
                plain1[n][i], plain2[n][i], threaded[n][i]
            )
        })
        .collect();
    assert!(
        unexpected.is_empty(),
        "{name}: {} byte(s) differ with -M, the first ones: {shown:#?}",
        unexpected.len()
    );
    assert_eq!(stats1, stats_m, "{name}: the statistics");
    assert!(stats1.contains(&flows.to_string()), "{name}: {stats1}");
}

#[test]
fn threaded_export_gives_the_same_datagrams_and_statistics_at_the_end_of_a_file() {
    check(500, &[], "end");
}

#[test]
fn threaded_export_gives_the_same_datagrams_and_statistics_with_many_forced_expiries() {
    // -m 5: a batch of flows is expired for almost every packet, so the queue fills up.
    check(2000, &["-m", "5"], "forced");
}
