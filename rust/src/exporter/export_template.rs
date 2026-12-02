//! NetFlow v9 and IPFIX: the templates and the option records.
//!
//! Original: `export_template.c`.
#![allow(non_snake_case)]
#![allow(dead_code)]

use crate::common::{FlowTrackParameters, TrackLevel};
use crate::exporter::SendParameter;
use crate::exporter::export::*;
use crate::exporter::export_common::{
    IPFIX_OPTION_TEMPLATE_SET_ID, IPFIX_SOFTFLOWD_ICMPV4_TEMPLATE_ID,
    IPFIX_SOFTFLOWD_ICMPV6_TEMPLATE_ID, IPFIX_SOFTFLOWD_OPTION_TEMPLATE_ID,
    IPFIX_SOFTFLOWD_V4_TEMPLATE_ID, IPFIX_SOFTFLOWD_V6_TEMPLATE_ID, IPFIX_TEMPLATE_SET_ID,
    NETFLOW9_OPTION_TEMPLATE_SET_ID, NETFLOW9_TEMPLATE_SET_ID, REVERSE_PEN, TMPLICMPV4, TMPLICMPV6,
    TMPLMAX, TMPLV4, TMPLV6, interface_name_field,
};

// -------------------------------------------------------------------
// NetFlow v9 / IPFIX: Templated Export
// -------------------------------------------------------------------

const IPFIX_MPLS_TOP_LABEL_STACK_SECTION: u16 = 70;
const IPFIX_MPLS_LABEL_STACK_SECTION_SIZE: usize = 3;

#[derive(Clone)]
pub(super) struct ExportTemplate {
    pub(super) template_id: u16,
    pub(super) fields: Vec<FieldSpecEncoder>,
    pub(super) bi_fields: Vec<FieldSpecEncoder>,
    pub(super) data_len: usize,
}

/// Original: `ipfix_init_templates()` in `export_template.c`, with the functions that it calls.
pub(super) fn build_templates(
    param: &FlowTrackParameters,
    bi_flag: bool,
    version: u16,
) -> [ExportTemplate; TMPLMAX] {
    let mut tmpls = Vec::with_capacity(TMPLMAX);

    for idx in 0..TMPLMAX {
        let (v6, icmp, tmpl_id) = match idx {
            TMPLV4 => (false, false, IPFIX_SOFTFLOWD_V4_TEMPLATE_ID),
            TMPLICMPV4 => (false, true, IPFIX_SOFTFLOWD_ICMPV4_TEMPLATE_ID),
            TMPLV6 => (true, false, IPFIX_SOFTFLOWD_V6_TEMPLATE_ID),
            TMPLICMPV6 => (true, true, IPFIX_SOFTFLOWD_ICMPV6_TEMPLATE_ID),
            _ => (false, false, IPFIX_SOFTFLOWD_V4_TEMPLATE_ID),
        };

        let mut fields = Vec::new();
        // IP Addrs
        if v6 {
            fields.push(FieldSpecEncoder {
                ie: 27,
                length: 16,
                encoder: enc_sourceIPv6Address,
            });
            fields.push(FieldSpecEncoder {
                ie: 28,
                length: 16,
                encoder: enc_destinationIPv6Address,
            });
        } else {
            fields.push(FieldSpecEncoder {
                ie: 8,
                length: 4,
                encoder: enc_sourceIPv4Address,
            });
            fields.push(FieldSpecEncoder {
                ie: 12,
                length: 4,
                encoder: enc_destinationIPv4Address,
            });
        }

        // Time fields
        // Absolute (calendar) timestamps are IPFIX only; NetFlow v9 always
        // uses the relative sysUpTime form, as the C version does.
        if version == 10 && param.time_format == b's' {
            fields.push(FieldSpecEncoder {
                ie: 150,
                length: 4,
                encoder: enc_flowStartSeconds,
            });
            fields.push(FieldSpecEncoder {
                ie: 151,
                length: 4,
                encoder: enc_flowEndSeconds,
            });
        } else if version == 10 && param.time_format == b'm' {
            fields.push(FieldSpecEncoder {
                ie: 152,
                length: 8,
                encoder: enc_flowStartMilliSeconds,
            });
            fields.push(FieldSpecEncoder {
                ie: 153,
                length: 8,
                encoder: enc_flowEndMilliSeconds,
            });
        } else if version == 10 && (param.time_format == b'M' || param.time_format == b'n') {
            fields.push(FieldSpecEncoder {
                ie: 154,
                length: 8,
                encoder: enc_flowStartMicroSeconds,
            });
            fields.push(FieldSpecEncoder {
                ie: 155,
                length: 8,
                encoder: enc_flowEndMicroSeconds,
            });
        } else {
            fields.push(FieldSpecEncoder {
                ie: 22,
                length: 4,
                encoder: enc_flowStartSysUpTime,
            });
            fields.push(FieldSpecEncoder {
                ie: 21,
                length: 4,
                encoder: enc_flowEndSysUpTime,
            });
        }

        // Common fields
        fields.push(FieldSpecEncoder {
            ie: 1,
            length: 4,
            encoder: enc_octetDeltaCount,
        });
        fields.push(FieldSpecEncoder {
            ie: 2,
            length: 4,
            encoder: enc_packetDeltaCount,
        });
        fields.push(FieldSpecEncoder {
            ie: 10,
            length: 4,
            encoder: enc_ifidx32,
        });
        fields.push(FieldSpecEncoder {
            ie: 14,
            length: 4,
            encoder: enc_ifidx32,
        });
        fields.push(FieldSpecEncoder {
            ie: 61,
            length: 1,
            encoder: enc_flowDirection,
        });
        fields.push(FieldSpecEncoder {
            ie: 136,
            length: 1,
            encoder: enc_flowEndReason,
        });

        // Transport / ICMP
        if icmp {
            let ie = if v6 { 139 } else { 32 };
            fields.push(FieldSpecEncoder {
                ie,
                length: 2,
                encoder: enc_icmpTypeCode,
            });
            fields.push(FieldSpecEncoder {
                ie: 4,
                length: 1,
                encoder: enc_protocolIdentifier,
            });
            fields.push(FieldSpecEncoder {
                ie: 60,
                length: 1,
                encoder: enc_ipVersion,
            });
            fields.push(FieldSpecEncoder {
                ie: 5,
                length: 1,
                encoder: enc_ipClassOfService,
            });
        } else {
            fields.push(FieldSpecEncoder {
                ie: 7,
                length: 2,
                encoder: enc_sourceTransportPort,
            });
            fields.push(FieldSpecEncoder {
                ie: 11,
                length: 2,
                encoder: enc_destinationTransportPort,
            });
            fields.push(FieldSpecEncoder {
                ie: 4,
                length: 1,
                encoder: enc_protocolIdentifier,
            });
            fields.push(FieldSpecEncoder {
                ie: 6,
                length: 1,
                encoder: enc_tcpControlBits,
            });
            fields.push(FieldSpecEncoder {
                ie: 60,
                length: 1,
                encoder: enc_ipVersion,
            });
            fields.push(FieldSpecEncoder {
                ie: 5,
                length: 1,
                encoder: enc_ipClassOfService,
            });
        }

        if param.track_level >= TrackLevel::FullVlan {
            fields.push(FieldSpecEncoder {
                ie: 58,
                length: 2,
                encoder: enc_vlanId,
            });
            fields.push(FieldSpecEncoder {
                ie: 59,
                length: 2,
                encoder: enc_postVlanId,
            });
        }
        if param.track_level >= TrackLevel::FullVlanEther {
            fields.push(FieldSpecEncoder {
                ie: 56,
                length: 6,
                encoder: enc_sourceMacAddress,
            });
            fields.push(FieldSpecEncoder {
                ie: 57,
                length: 6,
                encoder: enc_postDestinationMacAddress,
            });
        }

        // ICMP has no Biflow template: the type and code of a reply (echo
        // reply) differ from those of the request (echo), so it is exported
        // as one record for each direction.
        let mut bi_fields = Vec::new();
        if bi_flag && !icmp {
            bi_fields.push(FieldSpecEncoder {
                ie: 1 | 0x8000,
                length: 4,
                encoder: enc_octetDeltaCount,
            });
            bi_fields.push(FieldSpecEncoder {
                ie: 2 | 0x8000,
                length: 4,
                encoder: enc_packetDeltaCount,
            });
            bi_fields.push(FieldSpecEncoder {
                ie: 5 | 0x8000,
                length: 1,
                encoder: enc_ipClassOfService,
            });
            bi_fields.push(FieldSpecEncoder {
                ie: 6 | 0x8000,
                length: 1,
                encoder: enc_tcpControlBits,
            });
        }

        let mut data_len = fields.iter().map(|f| f.length).sum::<usize>()
            + bi_fields.iter().map(|f| f.length).sum::<usize>();
        data_len += param.max_num_label as usize * 3;

        tmpls.push(ExportTemplate {
            template_id: tmpl_id,
            fields,
            bi_fields,
            data_len,
        });
    }

    [
        tmpls[0].clone(),
        tmpls[1].clone(),
        tmpls[2].clone(),
        tmpls[3].clone(),
    ]
}

/// Original: `ipfix_put_templates()` in `export_template.c`; the option template and the option record, which C makes in `ipfix_init_option()` and `ipfix_send_option()`, are written here too.
pub(super) fn put_templates(
    packet: &mut Vec<u8>,
    tmpls: &[ExportTemplate; TMPLMAX],
    bi_flag: bool,
    version: u16,
    sp: &SendParameter,
) {
    let template_set_id = if version == 10 {
        IPFIX_TEMPLATE_SET_ID
    } else {
        NETFLOW9_TEMPLATE_SET_ID
    };
    for tmpl in tmpls {
        let set_start = packet.len();
        packet.extend_from_slice(&template_set_id.to_be_bytes());
        let len_offset = packet.len();
        packet.extend_from_slice(&0u16.to_be_bytes());

        packet.extend_from_slice(&tmpl.template_id.to_be_bytes());
        let count =
            (tmpl.fields.len() + tmpl.bi_fields.len() + sp.param.max_num_label as usize) as u16;
        packet.extend_from_slice(&count.to_be_bytes());

        for f in &tmpl.fields {
            packet.extend_from_slice(&f.ie.to_be_bytes());
            packet.extend_from_slice(&(f.length as u16).to_be_bytes());
        }
        if bi_flag {
            for f in &tmpl.bi_fields {
                packet.extend_from_slice(&f.ie.to_be_bytes());
                packet.extend_from_slice(&(f.length as u16).to_be_bytes());
                packet.extend_from_slice(&REVERSE_PEN.to_be_bytes());
            }
        }
        for k in 0..sp.param.max_num_label as usize {
            let ie = (IPFIX_MPLS_TOP_LABEL_STACK_SECTION + k as u16).to_be_bytes();
            packet.extend_from_slice(&ie);
            let len = (IPFIX_MPLS_LABEL_STACK_SECTION_SIZE as u16).to_be_bytes();
            packet.extend_from_slice(&len);
        }

        let set_len = (packet.len() - set_start) as u16;
        packet[len_offset..len_offset + 2].copy_from_slice(&set_len.to_be_bytes());
    }

    if version == 9 {
        // NetFlow v9 Option Template (Set ID: 1)
        let opt_tmpl_start = packet.len();
        packet.extend_from_slice(&NETFLOW9_OPTION_TEMPLATE_SET_ID.to_be_bytes());
        let opt_tmpl_len_offset = packet.len();
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&IPFIX_SOFTFLOWD_OPTION_TEMPLATE_ID.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes()); // scope_length
        packet.extend_from_slice(&12u16.to_be_bytes()); // option_length (3 fields * 4 = 12)

        packet.extend_from_slice(&2u16.to_be_bytes()); // scope: interface
        packet.extend_from_slice(&4u16.to_be_bytes());

        packet.extend_from_slice(&34u16.to_be_bytes()); // samplingInterval
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&35u16.to_be_bytes()); // samplingAlgorithm
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&82u16.to_be_bytes()); // interfaceName
        packet.extend_from_slice(&16u16.to_be_bytes());

        let opt_tmpl_len = (packet.len() - opt_tmpl_start) as u16;
        packet[opt_tmpl_len_offset..opt_tmpl_len_offset + 2]
            .copy_from_slice(&opt_tmpl_len.to_be_bytes());

        // NetFlow v9 Option Data Record (Set ID: 256)
        let opt_data_start = packet.len();
        packet.extend_from_slice(&IPFIX_SOFTFLOWD_OPTION_TEMPLATE_ID.to_be_bytes());
        let opt_data_len_offset = packet.len();
        packet.extend_from_slice(&0u16.to_be_bytes());

        packet.extend_from_slice(&(sp.ifidx as u32).to_be_bytes());
        let rate = if sp.param.sample_rate > 1 {
            sp.param.sample_rate
        } else {
            1
        };
        packet.extend_from_slice(&rate.to_be_bytes());
        packet.push(1); // samplingAlgorithm: deterministic (1)

        packet.extend_from_slice(&interface_name_field(&sp.param.interface_name));

        let opt_data_len = (packet.len() - opt_data_start) as u16;
        packet[opt_data_len_offset..opt_data_len_offset + 2]
            .copy_from_slice(&opt_data_len.to_be_bytes());
        return;
    }

    // IPFIX Option Template (Set ID: 3)
    let opt_tmpl_start = packet.len();
    packet.extend_from_slice(&IPFIX_OPTION_TEMPLATE_SET_ID.to_be_bytes());
    let opt_tmpl_len_offset = packet.len();
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&IPFIX_SOFTFLOWD_OPTION_TEMPLATE_ID.to_be_bytes());
    packet.extend_from_slice(&10u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());

    packet.extend_from_slice(&143u16.to_be_bytes()); // meteringProcessId
    packet.extend_from_slice(&4u16.to_be_bytes());

    let opt_fields: [(u16, u16); 9] = [
        (160, 8),  // systemInitTimeMilliseconds
        (305, 4),  // samplingPacketInterval
        (306, 4),  // samplingPacketSpace
        (304, 2),  // selectorAlgorithm
        (82, 16),  // interfaceName
        (130, 4),  // exporterIPv4Address
        (131, 16), // exporterIPv6Address
        (403, 4),  // originalExporterIPv4Address
        (404, 16), // originalExporterIPv6Address
    ];
    for (ie, len) in opt_fields {
        packet.extend_from_slice(&ie.to_be_bytes());
        packet.extend_from_slice(&len.to_be_bytes());
    }
    let opt_tmpl_len = (packet.len() - opt_tmpl_start) as u16;
    packet[opt_tmpl_len_offset..opt_tmpl_len_offset + 2]
        .copy_from_slice(&opt_tmpl_len.to_be_bytes());

    // IPFIX Option Data Record (Set ID: 256)
    let opt_data_start = packet.len();
    packet.extend_from_slice(&IPFIX_SOFTFLOWD_OPTION_TEMPLATE_ID.to_be_bytes());
    let opt_data_len_offset = packet.len();
    packet.extend_from_slice(&0u16.to_be_bytes());

    let pid = std::process::id();
    packet.extend_from_slice(&pid.to_be_bytes());

    let boot_ms = (sp.param.system_boot_time.tv_sec as u64) * 1000
        + (sp.param.system_boot_time.tv_usec as u64) / 1000;
    packet.extend_from_slice(&boot_ms.to_be_bytes());

    // RFC 5477 8.2.2: 1 in N packets is an interval of 1 and a space of N - 1.
    let interval: u32 = 1;
    let space = if sp.param.sample_rate > 0 {
        sp.param.sample_rate - 1
    } else {
        0
    };
    packet.extend_from_slice(&interval.to_be_bytes());
    packet.extend_from_slice(&space.to_be_bytes());

    packet.extend_from_slice(&1u16.to_be_bytes());

    packet.extend_from_slice(&interface_name_field(&sp.param.interface_name));

    let mut exporter_addr = [0u8; 4 + 16 + 4 + 16];
    if let Some(ip) = sp.param.exporter_ip {
        match ip {
            std::net::IpAddr::V4(v4) => {
                let octets = v4.octets();
                exporter_addr[0..4].copy_from_slice(&octets);
                exporter_addr[20..24].copy_from_slice(&octets);
            }
            std::net::IpAddr::V6(v6) => {
                let octets = v6.octets();
                exporter_addr[4..20].copy_from_slice(&octets);
                exporter_addr[24..40].copy_from_slice(&octets);
            }
        }
    }
    packet.extend_from_slice(&exporter_addr);

    let opt_data_len = (packet.len() - opt_data_start) as u16;
    packet[opt_data_len_offset..opt_data_len_offset + 2]
        .copy_from_slice(&opt_data_len.to_be_bytes());
}
