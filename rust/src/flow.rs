//! The flow table: the key of a flow and its hash, the way a flow is looked up, and the tracker
//! that holds the flows and the expiry tree.
//!
//! Original: `flow.c`.
#![allow(dead_code)]

use crate::common::{ExpiryKey, Flow, FlowTrackParameters, TrackLevel};
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;

/// A fast hasher for the flow table (multiply and rotate, as the FxHash of rustc).
///
/// The standard SipHash took 41 % of the instructions of a replay: a FlowKey has
/// many small fields and is hashed for every packet.  A flow key is not secret,
/// so the table is seeded at random (FlowBuildHasher) against hash flooding.
#[derive(Clone, Copy, Debug)]
pub struct FlowHasher {
    hash: u64,
}

const FLOW_HASH_K: u64 = 0x517c_c1b7_2722_0a95;

impl FlowHasher {
    /// A hasher with a fixed seed: for the slot of the hash lookup modes, which
    /// must be the same in every run.
    pub fn with_seed(seed: u64) -> Self {
        FlowHasher { hash: seed }
    }

    #[inline]
    fn add(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(FLOW_HASH_K);
    }
}

impl Hasher for FlowHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut b = bytes;
        while b.len() >= 8 {
            self.add(u64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]));
            b = &b[8..];
        }
        if b.len() >= 4 {
            self.add(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64);
            b = &b[4..];
        }
        if b.len() >= 2 {
            self.add(u16::from_le_bytes([b[0], b[1]]) as u64);
            b = &b[2..];
        }
        if let Some(&x) = b.first() {
            self.add(x as u64);
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add(i as u64);
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add(i as u64);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add(i as u64);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(i as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        // The low bits select the bucket of the table: mix them.
        self.hash.rotate_left(26)
    }
}

/// The hasher builder of the flow tables: FlowHasher with a seed that is chosen
/// at random when the table is made.
#[derive(Clone, Debug)]
pub struct FlowBuildHasher {
    seed: u64,
}

impl Default for FlowBuildHasher {
    fn default() -> Self {
        FlowBuildHasher {
            seed: std::collections::hash_map::RandomState::new().hash_one(0u64),
        }
    }
}

impl BuildHasher for FlowBuildHasher {
    type Hasher = FlowHasher;

    fn build_hasher(&self) -> FlowHasher {
        FlowHasher::with_seed(self.seed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FlowKey {
    pub af: u16, // libc::AF_INET (2) or libc::AF_INET6 (10)
    pub protocol: u8,
    pub addr: [IpAddr; 2],      // addr[0] <= addr[1]
    pub port: [u16; 2],         // Canonical matching addr
    pub vlanid: [u16; 2],       // Canonical matching addr
    pub ethermac: [[u8; 6]; 2], // Canonical matching addr
    /// The number of labels used: at most 10.
    pub mpls_label_depth: u8,
    pub mpls_labels: [u32; 10],
}

/// The hash is the same for equal keys, as `Eq` needs, and it hashes the labels
/// that are used only (`mpls_label_depth` of the 10): the key is hashed for every
/// packet.
/// The VLAN id (16 bits) and a MAC address (48 bits) in one 64 bit word.
#[inline(always)]
fn vlan_and_mac(vlan: u16, mac: &[u8; 6]) -> u64 {
    let low = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
    let high = u16::from_le_bytes([mac[4], mac[5]]);
    u64::from(low) | (u64::from(high) << 32) | (u64::from(vlan) << 48)
}

impl std::hash::Hash for FlowKey {
    /// Original: `flow_hash()` in `flow.c`.
    fn hash<H: Hasher>(&self, state: &mut H) {
        let depth = usize::from(self.mpls_label_depth).min(self.mpls_labels.len());
        // The fields are packed into 64 bit words: every word is a step of the hash.
        // The family, the protocol, the depth of the labels and the two ports.
        state.write_u64(
            u64::from(self.af)
                | (u64::from(self.mpls_label_depth) << 16)
                | (u64::from(self.protocol) << 24)
                | (u64::from(self.port[0]) << 32)
                | (u64::from(self.port[1]) << 48),
        );
        match (&self.addr[0], &self.addr[1]) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                state.write_u64((u64::from(u32::from(*a)) << 32) | u64::from(u32::from(*b)));
            }
            (a, b) => {
                for addr in [a, b] {
                    match addr {
                        IpAddr::V4(v4) => state.write_u32(u32::from(*v4)),
                        IpAddr::V6(v6) => state.write_u128(u128::from(*v6)),
                    }
                }
            }
        }
        // Each direction: the VLAN id (16 bits) and the MAC address (48 bits).
        state.write_u64(vlan_and_mac(self.vlanid[0], &self.ethermac[0]));
        state.write_u64(vlan_and_mac(self.vlanid[1], &self.ethermac[1]));
        for label in &self.mpls_labels[..depth] {
            state.write_u32(*label);
        }
    }
}

impl FlowKey {
    // The arguments mirror the C version, which passes the same values.
    /// Original: the canonical order of the two endpoints in `process_packet()` and `flow_swap_directions()` (`packet.c`).
    #[allow(clippy::too_many_arguments)]
    pub fn canonical(
        af: u16,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        src_vlan: u16,
        dst_vlan: u16,
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        mpls_labels: &[u32],
        track_level: TrackLevel,
    ) -> (Self, usize) {
        // Check which direction is index 0 or 1
        let a_is_lower = src_ip < dst_ip || (src_ip == dst_ip && src_port <= dst_port);
        let ndx = if a_is_lower { 0 } else { 1 };

        let mut addr = [src_ip, dst_ip];
        let mut port = [src_port, dst_port];
        let mut vlanid = [src_vlan, dst_vlan];
        let mut ethermac = [src_mac, dst_mac];

        if !a_is_lower {
            addr = [dst_ip, src_ip];
            port = [dst_port, src_port];
            vlanid = [dst_vlan, src_vlan];
            ethermac = [dst_mac, src_mac];
        }

        let mut key = FlowKey {
            af,
            protocol: 0,
            addr,
            port: [0, 0],
            vlanid: [0, 0],
            ethermac: [[0; 6]; 2],
            mpls_label_depth: 0,
            mpls_labels: [0; 10],
        };

        if track_level >= TrackLevel::IpProto {
            key.protocol = protocol;
        }
        if track_level >= TrackLevel::IpProtoPort {
            key.port = port;
        }
        if track_level >= TrackLevel::FullVlan {
            key.vlanid = vlanid;
        }
        if track_level >= TrackLevel::FullVlanEther {
            key.ethermac = ethermac;
        }

        let depth = mpls_labels.len().min(10);
        key.mpls_label_depth = depth as u8;
        key.mpls_labels[..depth].copy_from_slice(&mpls_labels[..depth]);

        (key, ndx)
    }

    /// Original: `flow_index()` in `flow.c`.
    pub fn hash_index(&self, nbuckets: u32) -> u32 {
        use std::hash::Hash;
        let mut hasher = FlowHasher::with_seed(0);
        self.hash(&mut hasher);
        (hasher.finish() as u32) & (nbuckets.saturating_sub(1))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowLookupMode {
    Tree,
    HashTree,
    Hash,
}

impl FlowLookupMode {
    /// Parse the argument of `-F` (case-insensitive).
    pub fn from_name(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "tree" => Some(FlowLookupMode::Tree),
            "hash-tree" => Some(FlowLookupMode::HashTree),
            "hash" => Some(FlowLookupMode::Hash),
            _ => None,
        }
    }

    /// Original: `flow_lookup_name()` in `flow.c`.
    pub fn name(&self) -> &'static str {
        match self {
            FlowLookupMode::Tree => "tree",
            FlowLookupMode::HashTree => "hash-tree",
            FlowLookupMode::Hash => "hash",
        }
    }
}

pub struct FlowTracker {
    pub flows: HashMap<FlowKey, Flow, FlowBuildHasher>,
    pub expiries: BTreeMap<ExpiryKey, std::sync::Arc<FlowKey>>,
    pub param: FlowTrackParameters,
    pub flow_lookup: FlowLookupMode,
    pub flow_slots: HashMap<u32, FlowKey, FlowBuildHasher>,
    pub nbuckets: u32,
}

impl FlowTracker {
    /// Original: `init_flowtrack()` in `flow.c`.
    pub fn new(max_flows: u32) -> Self {
        let param = FlowTrackParameters {
            max_flows,
            ..Default::default()
        };
        // Compute nbuckets as power of two >= max_flows
        let mut nbuckets = 1024u32;
        while nbuckets < max_flows && nbuckets < (1 << 24) {
            nbuckets <<= 1;
        }
        FlowTracker {
            flows: HashMap::default(),
            expiries: BTreeMap::new(),
            param,
            flow_lookup: FlowLookupMode::HashTree,
            flow_slots: HashMap::default(),
            nbuckets,
        }
    }

    /// Original: `flow_table_init()` in `flow.c`: the number of buckets (Rust needs no allocation).
    pub fn set_flow_lookup(&mut self, mode: FlowLookupMode) {
        self.flow_lookup = mode;
        let mut want = self.param.max_flows as u64;
        if mode == FlowLookupMode::Hash {
            want *= 2;
        }
        let mut nbuckets = 1u64;
        if mode == FlowLookupMode::Tree {
            nbuckets = 1;
        } else {
            while nbuckets < want && nbuckets < (1 << 24) {
                nbuckets <<= 1;
            }
        }
        self.nbuckets = nbuckets as u32;
    }

    /// Prints how the flow table is sized (debug mode, `-D`).
    ///
    /// Original: `flow_table_report()` in `flow.c`.  C also tells how many bytes the bucket array
    /// takes; Rust has no bucket array (the buckets only tell how the flows are spread, for the
    /// statistics), so the second line says that, and the sizes of the third line are those of
    /// the Rust structures.
    pub fn flow_table_report(&self) {
        eprintln!(
            "Flow table: mode={} buckets={} (max_flows={}{})",
            self.flow_lookup.name(),
            self.nbuckets,
            self.param.max_flows,
            if self.nbuckets == 1 << 24 {
                ", at the cap"
            } else {
                ""
            }
        );
        eprintln!("Flow table: no bucket array (the buckets only tell how the flows are spread)");
        let (flow, expiry) = (
            std::mem::size_of::<Flow>(),
            std::mem::size_of::<ExpiryKey>(),
        );
        eprintln!(
            "Flow table: flows at max_flows: {} bytes (FLOW {flow} + EXPIRY {expiry} each)",
            self.param.max_flows as usize * (flow + expiry)
        );
    }

    /// Original: `flow_table_usage()` in `flow.c`.
    pub fn table_usage(&self) -> (u32, u32) {
        if self.flow_lookup == FlowLookupMode::Hash {
            let used = self
                .flow_slots
                .values()
                .filter(|k| self.flows.contains_key(*k))
                .count() as u32;
            let maxdepth = if used > 0 { 1 } else { 0 };
            (used, maxdepth)
        } else if self.flow_lookup == FlowLookupMode::Tree {
            let used = self.flows.len() as u32;
            let maxdepth = used;
            (used, maxdepth)
        } else {
            // HashTree
            let mut counts = HashMap::new();
            for key in self.flows.keys() {
                let bucket = key.hash_index(self.nbuckets);
                *counts.entry(bucket).or_insert(0usize) += 1;
            }
            let used = counts.len() as u32;
            let maxdepth = counts.values().cloned().max().unwrap_or(0) as u32;
            (used, maxdepth)
        }
    }
}
