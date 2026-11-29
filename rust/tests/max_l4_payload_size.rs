//! `--max-l4-payload-size`: the largest L4 payload size of an IPFIX, NetFlow v9 or PSAMP packet.
//!
//! This is a test binary of its own on purpose: the size is a process-wide setting, as in C.

mod common;

use std::net::UdpSocket;
use std::sync::Mutex;
use std::time::Duration;

use rsoftflowd::common::{FlowTrackParameters, TimeVal};
use rsoftflowd::exporter::export_common::{
    IPFIX_SOFTFLOWD_LIMIT_L4_PAYLOAD_SIZE, IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE,
    IPFIX_SOFTFLOWD_MIN_L4_PAYLOAD_SIZE, ipfix_get_max_l4_payload_size,
    ipfix_set_max_l4_payload_size, set_pkts_until_template,
};
use rsoftflowd::exporter::psamp::{psamp_datalinkframe_size, reset_psamp_state, send_psamp};
use rsoftflowd::exporter::{Destination, ExportSocket, NetflowTarget, SendParameter, send_flows};

static TEST_LOCK: Mutex<()> = Mutex::new(());

/// A target that sends to a local socket, and that socket.
fn local_target(version: u32) -> (NetflowTarget, UdpSocket) {
    let recv_socket = UdpSocket::bind("127.0.0.1:0").expect("Failed to bind the receiver");
    let recv_addr = recv_socket.local_addr().unwrap();
    let send_socket = UdpSocket::bind("127.0.0.1:0").expect("Failed to bind the sender");
    send_socket.connect(recv_addr).unwrap();
    recv_socket
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let target = NetflowTarget {
        destinations: vec![Destination {
            socket: ExportSocket::Udp(send_socket),
            arg: recv_addr.to_string(),
        }],
        version,
        is_loadbalance: false,
    };
    (target, recv_socket)
}

/// Every datagram that arrives at the socket.
fn receive_all(socket: &UdpSocket) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    let mut buf = vec![0u8; 70000];
    while let Ok(len) = socket.recv(&mut buf) {
        datagrams.push(buf[..len].to_vec());
    }
    datagrams
}

fn param() -> FlowTrackParameters {
    FlowTrackParameters {
        system_boot_time: TimeVal {
            tv_sec: 1599999900,
            tv_usec: 0,
        },
        adjust_time: true,
        last_packet_time: TimeVal {
            tv_sec: 1600000010,
            tv_usec: 0,
        },
        ..Default::default()
    }
}

/// Exports 60 flows and returns the datagrams.
fn export_flows(version: u32) -> Vec<Vec<u8>> {
    let (target, recv_socket) = local_target(version);
    let flows: Vec<_> = (0..60)
        .map(|i| {
            let mut flow = common::make_dummy_flow();
            flow.flow_seq = i + 1;
            flow
        })
        .collect();
    let flow_refs: Vec<_> = flows.iter().collect();
    let mut param = param();
    let sp = SendParameter {
        flows: &flow_refs,
        target: &target,
        ifidx: 1,
        param: &mut param,
        verbose: false,
    };
    set_pkts_until_template(0);
    assert!(send_flows(sp) > 0, "send_flows returned an error");
    receive_all(&recv_socket)
}

#[test]
fn test_the_default_is_1428_and_the_limits_are_those_of_c() {
    let _guard = TEST_LOCK.lock().unwrap();
    assert_eq!(IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE, 1428);
    assert_eq!(ipfix_get_max_l4_payload_size(), 1428);
    assert_eq!(IPFIX_SOFTFLOWD_MIN_L4_PAYLOAD_SIZE, 1024);
    assert_eq!(IPFIX_SOFTFLOWD_LIMIT_L4_PAYLOAD_SIZE, 65507);
}

#[test]
fn test_ipfix_and_netflow_v9_packets_follow_the_size() {
    let _guard = TEST_LOCK.lock().unwrap();
    for version in [10u32, 9] {
        let mut counts = Vec::new();
        for size in [
            IPFIX_SOFTFLOWD_MIN_L4_PAYLOAD_SIZE,
            IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE,
            9000,
        ] {
            ipfix_set_max_l4_payload_size(size);
            let datagrams = export_flows(version);
            assert!(!datagrams.is_empty(), "version {version}, size {size}");
            let largest = datagrams.iter().map(Vec::len).max().unwrap();
            assert!(largest <= size, "version {version}, size {size}: {largest}");
            // The packets are filled: a size that is large enough holds more than a smaller one.
            if size == IPFIX_SOFTFLOWD_MIN_L4_PAYLOAD_SIZE {
                assert!(largest > size - 150, "version {version}: {largest}");
            }
            counts.push(datagrams.len());
        }
        assert!(
            counts[0] > counts[1] && counts[1] >= counts[2],
            "{counts:?}"
        );
    }
    ipfix_set_max_l4_payload_size(IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE);
}

#[test]
fn test_psamp_data_packet_has_the_size() {
    let _guard = TEST_LOCK.lock().unwrap();
    for size in [IPFIX_SOFTFLOWD_MIN_L4_PAYLOAD_SIZE, 3000] {
        ipfix_set_max_l4_payload_size(size);
        reset_psamp_state();
        let (target, recv_socket) = local_target(10);
        let frame = vec![0xab; 2000];
        let sent = send_psamp(
            &frame,
            frame.len() as u32,
            TimeVal {
                tv_sec: 1600000000,
                tv_usec: 250000,
            },
            &target,
            7,
            &param(),
        );
        assert!(sent >= 0);
        let datagrams = receive_all(&recv_socket);
        // The template, 40 octets, and the data packet, which always has the size.
        assert_eq!(datagrams.len(), 2, "size {size}");
        assert_eq!(datagrams[0].len(), 40);
        let frame_section = size - 16 - 4 - 18;
        assert_eq!(psamp_datalinkframe_size(), frame_section);
        assert_eq!(
            u16::from_be_bytes([datagrams[0][38], datagrams[0][39]]) as usize,
            frame_section
        );
        assert_eq!(datagrams[1].len(), size, "size {size}");
        assert_eq!(
            u16::from_be_bytes([datagrams[1][2], datagrams[1][3]]) as usize,
            size
        );
    }
    ipfix_set_max_l4_payload_size(IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE);
}
