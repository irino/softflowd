#![allow(dead_code)]

use nix::time::{ClockId, clock_gettime};
use std::net::SocketAddr;

// The flow table is in flow.rs; these names are still found here.
#[allow(unused_imports)]
pub use crate::flow::{FlowBuildHasher, FlowHasher, FlowKey, FlowLookupMode, FlowTracker};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrackLevel {
    IpOnly,
    IpProto,
    IpProtoPort,
    Full,
    FullVlan,
    FullVlanEther,
}

impl TrackLevel {
    /// Parse the argument of `-T` (case-insensitive).
    pub fn from_name(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "ip" => Some(TrackLevel::IpOnly),
            "proto" => Some(TrackLevel::IpProto),
            "port" => Some(TrackLevel::IpProtoPort),
            "full" => Some(TrackLevel::Full),
            "vlan" => Some(TrackLevel::FullVlan),
            "ether" => Some(TrackLevel::FullVlanEther),
            _ => None,
        }
    }

    pub fn to_str(self) -> &'static str {
        match self {
            TrackLevel::IpOnly => "ip",
            TrackLevel::IpProto => "proto",
            TrackLevel::IpProtoPort => "port",
            TrackLevel::Full => "full",
            TrackLevel::FullVlan => "vlan",
            TrackLevel::FullVlanEther => "ether",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimeVal {
    pub tv_sec: i64,
    pub tv_usec: i32,
}

impl TimeVal {
    pub fn zero() -> Self {
        TimeVal {
            tv_sec: 0,
            tv_usec: 0,
        }
    }

    /// The wall clock, as `gettimeofday()`.
    pub fn now() -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        TimeVal {
            tv_sec: now.as_secs() as i64,
            tv_usec: now.subsec_micros() as i32,
        }
    }

    /// `self - other` in milliseconds, as `timeval_sub_ms()` of C: the arithmetic is 32 bits
    /// wide and wraps, so a time before `other` gives a large number, not 0.
    pub fn sub_ms(&self, other: &TimeVal) -> u32 {
        let mut sec = self.tv_sec - other.tv_sec;
        let mut usec = self.tv_usec - other.tv_usec;
        if usec < 0 {
            usec += 1_000_000;
            sec -= 1;
        }
        (sec as u32)
            .wrapping_mul(1000)
            .wrapping_add((usec / 1000) as u32)
    }
}

/// IPFIX flowEndReason values (information element 136, IANA IPFIX registry).
///
/// Original: `IPFIX_flowEndReason_*` in `ipfix.h` of the C version.
pub const FLOW_END_REASON_IDLE_TIMEOUT: u8 = 0x01;
/// flowEndReason: active timeout.
pub const FLOW_END_REASON_ACTIVE_TIMEOUT: u8 = 0x02;
/// flowEndReason: end of flow detected (TCP RST or both FINs).
pub const FLOW_END_REASON_END_OF_FLOW: u8 = 0x03;
/// flowEndReason: forced end.
pub const FLOW_END_REASON_FORCE_END: u8 = 0x04;
/// flowEndReason: lack of resources.
pub const FLOW_END_REASON_LACK_OF_RESOURCE: u8 = 0x05;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExpiryReason {
    General = 0,
    Tcp = 1,
    TcpRst = 2,
    TcpFin = 3,
    Udp = 4,
    Icmp = 5,
    MaxLife = 6,
    OverBytes = 7,
    Overflows = 8,
    Flush = 9,
    Collision = 10,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExpiryKey {
    pub expires_at: u32, // tv_sec
    pub flow_seq: u64,
}

#[derive(Clone, Debug)]
pub struct Flow {
    pub flow_seq: u64,
    pub flow_start: TimeVal,
    pub flow_last: TimeVal,
    pub octets: [u32; 2],
    pub packets: [u32; 2],
    pub tcp_flags: [u8; 2],
    pub tos: [u8; 2],
    pub ip6_flowlabel: [u32; 2],
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub flow_end_reason: u8,
    /// Shared with the tree of the expiries, so that a move in the tree does not copy the key.
    pub key: std::sync::Arc<FlowKey>,
    pub expiry_key: Option<ExpiryKey>,
    pub expiry_reason: ExpiryReason,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Statistic {
    pub min: f64,
    pub mean: f64,
    pub max: f64,
}

impl Statistic {
    /// Original: `update_statistic()` in `stats.c`.
    pub fn update(&mut self, new_val: f64, n: f64) {
        if n == 1.0 {
            self.min = new_val;
            self.mean = new_val;
            self.max = new_val;
        } else {
            self.min = self.min.min(new_val);
            self.max = self.max.max(new_val);
            self.mean = self.mean + ((new_val - self.mean) / n);
        }
    }
}

#[derive(Clone, Debug)]
pub struct FlowTrackParameters {
    pub full_l4hdr_check: bool,
    pub num_flows: u32,
    pub max_flows: u32,
    pub next_flow_seq: u64,
    pub system_boot_time: TimeVal,
    pub track_level: TrackLevel,

    // Timeouts in seconds
    pub tcp_timeout: i32,
    pub tcp_rst_timeout: i32,
    pub tcp_fin_timeout: i32,
    pub udp_timeout: i32,
    pub icmp_timeout: i32,
    pub general_timeout: i32,
    pub maximum_lifetime: i32,
    pub expiry_interval: i32,

    // Statistics
    pub total_packets: u64,
    pub non_sampled_packets: u64,
    pub frag_packets: u64,
    pub non_ip_packets: u64,
    pub bad_packets: u64,
    pub flows_expired: u64,
    pub flows_exported: u64,
    pub flows_dropped: u64,
    pub flows_force_expired: u64,
    pub packets_sent: u64,
    pub records_sent: u64,

    pub duration: Statistic,
    pub octets: Statistic,
    pub packets: Statistic,

    pub flows_pp: [u64; 256],
    pub octets_pp: [u64; 256],
    pub packets_pp: [u64; 256],
    pub duration_pp: [Statistic; 256],

    // Expiry reasons counts
    pub expired_general: u64,
    pub expired_tcp: u64,
    pub expired_tcp_rst: u64,
    pub expired_tcp_fin: u64,
    pub expired_udp: u64,
    pub expired_icmp: u64,
    pub expired_maxlife: u64,
    pub expired_overbytes: u64,
    pub expired_maxflows: u64,
    pub expired_flush: u64,
    pub expired_collision: u64,

    // Options
    pub sample_rate: u32,
    pub metering_process_id: u32,
    pub interface_name: String,
    /// The addresses of `-e` (the list of `getaddrinfo()` in C, `option.exporterAddr`), in the order
    /// of the resolver.  Empty without `-e`.
    pub exporter_addrs: Vec<SocketAddr>,

    // Optional MAC address used to determine IPFIX flowDirection
    pub direction_mac: Option<[u8; 6]>,
    pub direction_mac_set: bool,

    pub bidirection: bool,
    pub time_format: u8,
    pub pcap_buffer_size: usize,
    pub gauge_clock: bool,
    pub max_num_label: u8,
    pub boot_time_reinit: u64,
    pub adjust_time: bool,
    pub is_psamp: bool,
    pub use_thread: bool,
    pub last_packet_time: TimeVal,
    pub export_clocks: i64,
    pub export_calls: u64,
}

impl Default for FlowTrackParameters {
    fn default() -> Self {
        FlowTrackParameters {
            full_l4hdr_check: false,
            num_flows: 0,
            max_flows: 8192,
            next_flow_seq: 1,
            system_boot_time: TimeVal::zero(),
            track_level: TrackLevel::Full,
            tcp_timeout: 3600,
            tcp_rst_timeout: 120,
            tcp_fin_timeout: 300,
            udp_timeout: 300,
            icmp_timeout: 300,
            general_timeout: 3600,
            maximum_lifetime: 3600 * 24 * 7,
            expiry_interval: 60,
            total_packets: 0,
            non_sampled_packets: 0,
            frag_packets: 0,
            non_ip_packets: 0,
            bad_packets: 0,
            flows_expired: 0,
            flows_exported: 0,
            flows_dropped: 0,
            flows_force_expired: 0,
            packets_sent: 0,
            records_sent: 0,
            duration: Statistic::default(),
            octets: Statistic::default(),
            packets: Statistic::default(),
            flows_pp: [0; 256],
            octets_pp: [0; 256],
            packets_pp: [0; 256],
            duration_pp: [Statistic::default(); 256],
            expired_general: 0,
            expired_tcp: 0,
            expired_tcp_rst: 0,
            expired_tcp_fin: 0,
            expired_udp: 0,
            expired_icmp: 0,
            expired_maxlife: 0,
            expired_overbytes: 0,
            expired_maxflows: 0,
            expired_flush: 0,
            expired_collision: 0,
            sample_rate: 0,
            metering_process_id: std::process::id(),
            interface_name: String::new(),
            exporter_addrs: Vec::new(),
            direction_mac: None,
            direction_mac_set: false,
            bidirection: false,
            time_format: 0,
            pcap_buffer_size: 0,
            gauge_clock: false,
            max_num_label: 0,
            boot_time_reinit: 0,
            adjust_time: false,
            is_psamp: false,
            use_thread: false,
            last_packet_time: TimeVal::zero(),
            export_clocks: 0,
            export_calls: 0,
        }
    }
}

/// Return the CPU time of the process in microseconds (the unit of clock() with CLOCKS_PER_SEC = 1000000),
/// using nix::time::clock_gettime(ClockId::CLOCK_PROCESS_CPUTIME_ID).
pub fn cpu_clock() -> libc::clock_t {
    let ts = clock_gettime(ClockId::CLOCK_PROCESS_CPUTIME_ID)
        .expect("clock_gettime(CLOCK_PROCESS_CPUTIME_ID) failed");
    (ts.tv_sec() as libc::clock_t) * 1_000_000 + (ts.tv_nsec() as libc::clock_t) / 1_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cpu_clock_monotonic() {
        let t1 = cpu_clock();
        let mut sum: u64 = 0;
        for i in 0..100000 {
            sum = sum.wrapping_add(i);
        }
        let _ = sum;
        let t2 = cpu_clock();
        assert!(t2 >= t1);
    }
}
