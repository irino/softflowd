use crate::common::{Flow, FlowTrackParameters, TimeVal};
use crate::exporter::SendParameter;
use crate::exporter::export::{ExportCtx, emit_group};
use crate::exporter::export_template::{build_templates, put_templates};
use std::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

pub const IPFIX_SOFTFLOWD_V4_TEMPLATE_ID: u16 = 1024;
pub const IPFIX_SOFTFLOWD_ICMPV4_TEMPLATE_ID: u16 = 1025;
pub const IPFIX_SOFTFLOWD_V6_TEMPLATE_ID: u16 = 2048;
pub const IPFIX_SOFTFLOWD_ICMPV6_TEMPLATE_ID: u16 = 2049;
pub const IPFIX_SOFTFLOWD_OPTION_TEMPLATE_ID: u16 = 256;
pub const IPFIX_DEFAULT_TEMPLATE_INTERVAL: i32 = 16;
/// The default of the largest L4 payload size in octets of an IPFIX, NetFlow v9 or PSAMP packet.
/// `--max-l4-payload-size` changes it at run time (`ipfix_set_max_l4_payload_size()`).
pub const IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE: usize = 1428;
/// The smallest value of `--max-l4-payload-size`: the templates, the option record and a flow
/// record of the largest template must fit in a packet.
pub const IPFIX_SOFTFLOWD_MIN_L4_PAYLOAD_SIZE: usize = 1024;
/// The largest value of `--max-l4-payload-size`: the largest UDP payload over IPv4.
pub const IPFIX_SOFTFLOWD_LIMIT_L4_PAYLOAD_SIZE: usize = 65507;

pub const IPFIX_TEMPLATE_SET_ID: u16 = 2;
pub const IPFIX_OPTION_TEMPLATE_SET_ID: u16 = 3;
pub const NETFLOW9_TEMPLATE_SET_ID: u16 = 0;
pub const NETFLOW9_OPTION_TEMPLATE_SET_ID: u16 = 1;

pub const REVERSE_PEN: u32 = 29305;

pub const TMPLV4: usize = 0;
pub const TMPLICMPV4: usize = 1;
pub const TMPLV6: usize = 2;
pub const TMPLICMPV6: usize = 3;
pub const TMPLMAX: usize = 4;

static IPFIX_PKTS_UNTIL_TEMPLATE: AtomicI32 = AtomicI32::new(-1);
static IPFIX_MAX_L4_PAYLOAD_SIZE: AtomicUsize =
    AtomicUsize::new(IPFIX_SOFTFLOWD_MAX_L4_PAYLOAD_SIZE);

/// Sets the largest L4 payload size of an IPFIX, NetFlow v9 or PSAMP packet (`--max-l4-payload-size`).
/// Call it before the first export.
///
/// Original: `ipfix_set_max_l4_payload_size()` of `export_common.c`.
pub fn ipfix_set_max_l4_payload_size(size: usize) {
    IPFIX_MAX_L4_PAYLOAD_SIZE.store(size, Ordering::Relaxed);
}

/// Returns the largest L4 payload size of an IPFIX, NetFlow v9 or PSAMP packet.
///
/// Original: `ipfix_get_max_l4_payload_size()` of `export_common.c`.
pub fn ipfix_get_max_l4_payload_size() -> usize {
    IPFIX_MAX_L4_PAYLOAD_SIZE.load(Ordering::Relaxed)
}

pub fn ipfix_resend_template() {
    let current = IPFIX_PKTS_UNTIL_TEMPLATE.load(Ordering::Relaxed);
    if current > 0 {
        IPFIX_PKTS_UNTIL_TEMPLATE.store(0, Ordering::Relaxed);
    }
}

pub fn get_pkts_until_template() -> i32 {
    IPFIX_PKTS_UNTIL_TEMPLATE.load(Ordering::Relaxed)
}

pub fn set_pkts_until_template(n: i32) {
    IPFIX_PKTS_UNTIL_TEMPLATE.store(n, Ordering::Relaxed);
}

pub fn decrement_pkts_until_template() {
    IPFIX_PKTS_UNTIL_TEMPLATE.fetch_sub(1, Ordering::Relaxed);
}

pub struct NtpTime {
    pub second: u32,
    pub fraction: u32,
}

pub fn conv_unix_to_ntp(tv: TimeVal) -> NtpTime {
    let second = (tv.tv_sec as u64 + 0x83AA7E80) as u32;
    let fraction = ((tv.tv_usec as f64 + 1.0) * (1u64 << 32) as f64 * 1.0e-6) as u32;
    NtpTime { second, fraction }
}

/// flowDirection (IPFIX IE 61, RFC 7011): 0x00 ingress, 0x01 egress.
pub const IPFIX_FLOWDIRECTION_INGRESS: u8 = 0x00;
pub const IPFIX_FLOWDIRECTION_EGRESS: u8 = 0x01;

pub fn ipfix_flow_direction(flow: &Flow, i: usize, param: &FlowTrackParameters) -> u8 {
    if param.direction_mac_set
        && param.track_level >= crate::common::TrackLevel::FullVlanEther
        && let Some(dir_mac) = param.direction_mac
    {
        if flow.key.ethermac[i] == dir_mac {
            return IPFIX_FLOWDIRECTION_EGRESS;
        }
        if flow.key.ethermac[i ^ 1] == dir_mac {
            return IPFIX_FLOWDIRECTION_INGRESS;
        }
    }
    i as u8
}

pub fn ipfix_flow_to_template_index(flow: &Flow) -> usize {
    if flow.key.af == libc::AF_INET as u16 {
        if flow.key.protocol == libc::IPPROTO_ICMP as u8 {
            TMPLICMPV4
        } else {
            TMPLV4
        }
    } else if flow.key.af == libc::AF_INET6 as u16 {
        if flow.key.protocol == libc::IPPROTO_ICMPV6 as u8 {
            TMPLICMPV6
        } else {
            TMPLV6
        }
    } else {
        TMPLV4
    }
}

pub fn valuate_icmp(flow: &Flow) -> bool {
    (flow.key.af == libc::AF_INET as u16 && flow.key.protocol == libc::IPPROTO_ICMP as u8)
        || (flow.key.af == libc::AF_INET6 as u16 && flow.key.protocol == libc::IPPROTO_ICMPV6 as u8)
}

pub fn export_build_flow_header(
    packet: &mut Vec<u8>,
    version: u16,
    param: &FlowTrackParameters,
) -> usize {
    let now = crate::exporter::get_active_now(param);
    let sys_uptime = now.sub_ms(&param.system_boot_time);

    match version {
        1 | 5 => {
            packet.extend_from_slice(&version.to_be_bytes());
            packet.extend_from_slice(&0u16.to_be_bytes()); // placeholder for flows count
            packet.extend_from_slice(&sys_uptime.to_be_bytes());
            packet.extend_from_slice(&(now.tv_sec as u32).to_be_bytes());
            packet.extend_from_slice(&((now.tv_usec * 1000) as u32).to_be_bytes());
            if version == 5 {
                packet.extend_from_slice(&(param.flows_exported as u32).to_be_bytes());
                packet.push(0); // engine_type
                packet.push(0); // engine_id
                let sampling = if param.sample_rate > 0 {
                    0x4000 | (param.sample_rate & 0x3FFF) as u16
                } else {
                    0
                };
                packet.extend_from_slice(&sampling.to_be_bytes());
            }
            packet.len()
        }
        9 => {
            packet.extend_from_slice(&9u16.to_be_bytes());
            packet.extend_from_slice(&0u16.to_be_bytes()); // placeholder for flows count
            packet.extend_from_slice(&sys_uptime.to_be_bytes());
            packet.extend_from_slice(&(now.tv_sec as u32).to_be_bytes());
            packet.extend_from_slice(
                &((param.flows_exported + param.records_sent) as u32).to_be_bytes(),
            );
            packet.extend_from_slice(&0u32.to_be_bytes()); // observation domain id
            packet.len()
        }
        _ => {
            // IPFIX (10)
            packet.extend_from_slice(&10u16.to_be_bytes());
            packet.extend_from_slice(&0u16.to_be_bytes()); // placeholder for length
            packet.extend_from_slice(&(now.tv_sec as u32).to_be_bytes());
            packet.extend_from_slice(
                &((param.flows_exported + param.records_sent) as u32).to_be_bytes(),
            );
            packet.extend_from_slice(&0u32.to_be_bytes()); // observation domain id
            packet.len()
        }
    }
}

/// Length of the interfaceName field (IE 82) of the option records.
pub const INTERFACE_NAME_FIELD_LEN: usize = 16;

/// Encode the interface name of the option records: the capture interface,
/// or the file name with `-r`, cut at 15 bytes and padded with zeros.  Like
/// the C version (it keeps the name in a buffer of 16 bytes with strlcpy), the
/// field always ends with a NUL.
///
/// Original: export.c (`enc_interfaceName()`)
pub fn interface_name_field(name: &str) -> [u8; INTERFACE_NAME_FIELD_LEN] {
    let mut field = [0u8; INTERFACE_NAME_FIELD_LEN];
    let bytes = name.as_bytes();
    let n = bytes.len().min(INTERFACE_NAME_FIELD_LEN - 1);
    field[..n].copy_from_slice(&bytes[..n]);
    field
}

/// Original: `send_ipfix_flows()` in `export_common.c`; the loop that writes a flow is
/// `ipfix_flow_to_flowset()` of `export_template.c`.
pub fn send_ipfix_flows(sp: &mut SendParameter, bi_flag: bool, version: u16) -> i32 {
    let tmpls = build_templates(sp.param, bi_flag, version);
    let num_flows = sp.flows.len();
    if version != 9 && version != 10 {
        return -1;
    }

    if get_pkts_until_template() <= 0 {
        set_pkts_until_template(0);
    }

    let max_l4_payload_size = ipfix_get_max_l4_payload_size();
    let mut num_packets = 0;
    let mut j = 0;
    static SEQUENCE: AtomicU32 = AtomicU32::new(1);
    // The records of a flow are built here and copied into the packet; the buffer is
    // used again for the next flow, not allocated for each flow.
    let mut flow_bytes: Vec<u8> = Vec::with_capacity(256);

    while j < num_flows {
        let mut packet = Vec::with_capacity(max_l4_payload_size);
        let _ = export_build_flow_header(&mut packet, version, sp.param);

        if get_pkts_until_template() <= 0 {
            put_templates(&mut packet, &tmpls, bi_flag, version, sp);
            set_pkts_until_template(IPFIX_DEFAULT_TEMPLATE_INTERVAL);

            if sp.target.is_loadbalance && sp.target.destinations.len() > 1 {
                let total_len = packet.len() as u16;
                if version == 10 {
                    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
                    let seq = (sp.param.records_sent & 0xffffffff) as u32;
                    packet[8..12].copy_from_slice(&seq.to_be_bytes());
                } else {
                    packet[2..4].copy_from_slice(&1u16.to_be_bytes());
                    let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
                    packet[12..16].copy_from_slice(&seq.to_be_bytes());
                }
                log::debug!("Sending flow packet len = {}", packet.len());
                let _ = sp.target.send_to_every_destination(&packet);
                packet.clear();
                let _ = export_build_flow_header(&mut packet, version, sp.param);
            }
        }

        let mut dh_offset: Option<usize> = None;
        let mut last_af = 0u16;
        let mut last_icmp_flag = -1i8;
        let mut records = 0usize;
        let mut last_valid = 0usize;
        let mut i = 0usize;

        while i + j < num_flows {
            let flow = sp.flows[i + j];
            let af = flow.key.af;
            let icmp_flag = if valuate_icmp(flow) { 1 } else { 0 };

            if dh_offset.is_none() || af != last_af || icmp_flag != last_icmp_flag {
                if let Some(dh_off) = dh_offset {
                    let pad = (4 - (packet.len() % 4)) % 4;
                    if pad > 0 {
                        packet.resize(packet.len() + pad, 0);
                    }
                    let set_len = (packet.len() - dh_off) as u16;
                    packet[dh_off + 2..dh_off + 4].copy_from_slice(&set_len.to_be_bytes());
                }

                if packet.len() + 4 > max_l4_payload_size {
                    dh_offset = None;
                    break;
                }

                last_valid = packet.len();
                let tmplindex = ipfix_flow_to_template_index(flow);
                let tmpl = &tmpls[tmplindex];
                let set_id = tmpl.template_id;
                dh_offset = Some(packet.len());
                packet.extend_from_slice(&set_id.to_be_bytes());
                packet.extend_from_slice(&0u16.to_be_bytes()); // placeholder
                last_af = af;
                last_icmp_flag = icmp_flag;
            }

            let tmplindex = ipfix_flow_to_template_index(flow);
            let tmpl = &tmpls[tmplindex];
            // A flow of ICMP is never a Biflow, see build_templates().
            let flow_bi = bi_flag && icmp_flag == 0;
            let frecnum = if flow_bi { 1 } else { 2 };
            let mut flow_written = 0;
            flow_bytes.clear();

            for dir in 0..frecnum {
                if !flow_bi && flow.octets[dir] == 0 {
                    continue;
                }
                let ctx = ExportCtx { sp, flow, i: dir };
                let old_len = flow_bytes.len();
                flow_bytes.resize(old_len + tmpl.data_len, 0);
                let mut off = emit_group(&tmpl.fields, &mut flow_bytes, old_len, &ctx);
                if flow_bi && dir == 0 {
                    let bictx = ExportCtx { sp, flow, i: 1 };
                    off = emit_group(&tmpl.bi_fields, &mut flow_bytes, off, &bictx);
                }
                for k in 0..sp.param.max_num_label as usize {
                    let lbl_bytes = flow.key.mpls_labels[k].to_be_bytes();
                    flow_bytes[off..off + 3].copy_from_slice(&lbl_bytes[1..4]);
                    off += 3;
                }
                flow_written += 1;
            }

            if flow_written == 0 || packet.len() + flow_bytes.len() > max_l4_payload_size {
                if last_valid > 0 {
                    packet.truncate(last_valid);
                    dh_offset = None;
                }
                break;
            }

            packet.extend_from_slice(&flow_bytes);
            records += flow_written;
            if let Some(dh_off) = dh_offset {
                let cur_len = u16::from_be_bytes([packet[dh_off + 2], packet[dh_off + 3]]) as usize;
                let new_len = (cur_len + flow_bytes.len()) as u16;
                packet[dh_off + 2..dh_off + 4].copy_from_slice(&new_len.to_be_bytes());
                // As C: the set ID is shown as the host reads the two octets of the packet, and the
                // length of the set includes its header of 4 octets.
                log::debug!(
                    "Flow {}/{}: r {} offset {} ie {:04x} len {}(0x{:04x})",
                    flow_written,
                    i,
                    j,
                    packet.len(),
                    u16::from_ne_bytes([packet[dh_off], packet[dh_off + 1]]),
                    new_len + 4,
                    new_len + 4
                );
            }
            last_valid = 0;
            i += 1;
        }

        if let Some(dh_off) = dh_offset {
            let pad = (4 - (packet.len() % 4)) % 4;
            if pad > 0 {
                packet.resize(packet.len() + pad, 0);
            }
            let set_len = (packet.len() - dh_off) as u16;
            packet[dh_off + 2..dh_off + 4].copy_from_slice(&set_len.to_be_bytes());
        }

        sp.param.records_sent += records as u64;
        let total_len = packet.len() as u16;
        if version == 10 {
            packet[2..4].copy_from_slice(&total_len.to_be_bytes());
            let seq = (sp.param.records_sent & 0xffffffff) as u32;
            packet[8..12].copy_from_slice(&seq.to_be_bytes());
        } else {
            packet[2..4].copy_from_slice(&(records as u16).to_be_bytes());
            let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
            packet[12..16].copy_from_slice(&seq.to_be_bytes());
        }
        log::debug!("Sending flow packet len = {}", packet.len());
        if sp.target.send_multi_destinations(&packet).is_err() {
            return -1;
        }

        num_packets += 1;
        decrement_pkts_until_template();
        j += i;
    }

    sp.param.flows_exported += j as u64;
    sp.param.packets_sent += num_packets as u64;

    num_packets
}

pub fn send_netflow_v9(sp: &mut SendParameter) -> i32 {
    send_ipfix_flows(sp, false, 9)
}

pub fn send_ipfix(sp: &mut SendParameter) -> i32 {
    send_ipfix_flows(sp, false, 10)
}

pub fn send_ipfix_bi(sp: &mut SendParameter) -> i32 {
    send_ipfix_flows(sp, true, 10)
}

#[cfg(test)]
mod interface_name_tests {
    use super::*;

    #[test]
    fn short_name_is_zero_padded() {
        let f = interface_name_field("eth0");
        assert_eq!(&f[..4], b"eth0");
        assert!(f[4..].iter().all(|&b| b == 0));
    }

    #[test]
    fn long_name_is_cut_at_15_bytes_and_ends_with_nul() {
        let f = interface_name_field("/tmp/a-long-file-name.pcap");
        assert_eq!(&f, b"/tmp/a-long-fil\0");
    }

    #[test]
    fn name_of_exactly_15_bytes_is_kept() {
        assert_eq!(
            &interface_name_field("0123456789abcde"),
            b"0123456789abcde\0"
        );
    }
}
