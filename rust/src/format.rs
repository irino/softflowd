//! The text of a time and of a flow, for the control socket and the debug log.
//!
//! Original: `format.c`.
use crate::common::Flow;

pub(crate) fn format_time(t: i64) -> String {
    let datetime = chrono::DateTime::from_timestamp(t, 0).unwrap_or_default();
    datetime.format("%Y-%m-%dT%H:%M:%S").to_string()
}

pub fn format_ethermac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn format_flow(flow: &Flow) -> String {
    let addr1 = flow.key.addr[0].to_string();
    let addr2 = flow.key.addr[1].to_string();
    let start_time = format_time(flow.flow_start.tv_sec);
    let fin_time = format_time(flow.flow_last.tv_sec);

    format!(
        "seq:{} [{}]:{} <> [{}]:{} proto:{} \
         octets>:{} packets>:{} octets<:{} packets<:{} \
         start:{}.{:03} finish:{}.{:03} tcp>:{:02x} tcp<:{:02x} \
         flowlabel>:{:08x} flowlabel<:{:08x} \
         vlan>:{} vlan<:{} ether:{} <> {}",
        flow.flow_seq,
        addr1,
        flow.key.port[0],
        addr2,
        flow.key.port[1],
        flow.key.protocol,
        flow.octets[0],
        flow.packets[0],
        flow.octets[1],
        flow.packets[1],
        start_time,
        (flow.flow_start.tv_usec + 500) / 1000,
        fin_time,
        (flow.flow_last.tv_usec + 500) / 1000,
        flow.tcp_flags[0],
        flow.tcp_flags[1],
        flow.ip6_flowlabel[0],
        flow.ip6_flowlabel[1],
        flow.key.vlanid[0],
        flow.key.vlanid[1],
        format_ethermac(&flow.key.ethermac[0]),
        format_ethermac(&flow.key.ethermac[1])
    )
}

/// A short text of a flow, for the debug log: `ADD FLOW` and `COLLISION`.
///
/// Original: `format_flow_brief()` in `format.c`.
pub fn format_flow_brief(flow: &Flow) -> String {
    let key = &flow.key;
    format!(
        "seq:{} [{}]:{} <> [{}]:{} proto:{} vlan>:{} vlan<:{}  ether:{} <> {} ",
        flow.flow_seq,
        key.addr[0],
        key.port[0],
        key.addr[1],
        key.port[1],
        key.protocol,
        key.vlanid[0],
        key.vlanid[1],
        format_ethermac(&key.ethermac[0]),
        format_ethermac(&key.ethermac[1])
    )
}
