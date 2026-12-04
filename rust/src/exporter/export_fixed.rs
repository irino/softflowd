//! NetFlow v1 and v5: the fixed export.
//!
//! Original: `export_fixed.c`.
#![allow(non_snake_case)]
#![allow(dead_code)]

use crate::exporter::SendParameter;
use crate::exporter::export::*;
use crate::exporter::export_common::export_build_flow_header;

// -------------------------------------------------------------------
// Field Tables
// -------------------------------------------------------------------

const FIELD_NETFLOW_V1V5_COMMON: [FieldSpecEncoder; 11] = [
    FieldSpecEncoder {
        ie: 8,
        length: 4,
        encoder: enc_sourceIPv4Address,
    },
    FieldSpecEncoder {
        ie: 12,
        length: 4,
        encoder: enc_destinationIPv4Address,
    },
    FieldSpecEncoder {
        ie: 15,
        length: 4,
        encoder: enc_zero,
    }, // NextHop
    FieldSpecEncoder {
        ie: 10,
        length: 2,
        encoder: enc_ifidx16,
    },
    FieldSpecEncoder {
        ie: 14,
        length: 2,
        encoder: enc_ifidx16,
    },
    FieldSpecEncoder {
        ie: 2,
        length: 4,
        encoder: enc_packetDeltaCount,
    },
    FieldSpecEncoder {
        ie: 1,
        length: 4,
        encoder: enc_octetDeltaCount,
    },
    FieldSpecEncoder {
        ie: 22,
        length: 4,
        encoder: enc_flowStartSysUpTime,
    },
    FieldSpecEncoder {
        ie: 21,
        length: 4,
        encoder: enc_flowEndSysUpTime,
    },
    FieldSpecEncoder {
        ie: 7,
        length: 2,
        encoder: enc_sourceTransportPort,
    },
    FieldSpecEncoder {
        ie: 11,
        length: 2,
        encoder: enc_destinationTransportPort,
    },
];

const FIELD_NETFLOWV1_TAIL: [FieldSpecEncoder; 5] = [
    FieldSpecEncoder {
        ie: 210,
        length: 2,
        encoder: enc_zero,
    },
    FieldSpecEncoder {
        ie: 4,
        length: 1,
        encoder: enc_protocolIdentifier,
    },
    FieldSpecEncoder {
        ie: 5,
        length: 1,
        encoder: enc_ipClassOfService,
    },
    FieldSpecEncoder {
        ie: 6,
        length: 1,
        encoder: enc_tcpControlBits,
    },
    FieldSpecEncoder {
        ie: 210,
        length: 7,
        encoder: enc_zero,
    },
];

const FIELD_NETFLOWV5_TAIL: [FieldSpecEncoder; 9] = [
    FieldSpecEncoder {
        ie: 210,
        length: 1,
        encoder: enc_zero,
    },
    FieldSpecEncoder {
        ie: 6,
        length: 1,
        encoder: enc_tcpControlBits,
    },
    FieldSpecEncoder {
        ie: 4,
        length: 1,
        encoder: enc_protocolIdentifier,
    },
    FieldSpecEncoder {
        ie: 5,
        length: 1,
        encoder: enc_ipClassOfService,
    },
    FieldSpecEncoder {
        ie: 16,
        length: 2,
        encoder: enc_zero,
    }, // bgpSourceAs
    FieldSpecEncoder {
        ie: 17,
        length: 2,
        encoder: enc_zero,
    }, // bgpDestAs
    FieldSpecEncoder {
        ie: 9,
        length: 1,
        encoder: enc_zero,
    }, // srcMask
    FieldSpecEncoder {
        ie: 13,
        length: 1,
        encoder: enc_zero,
    }, // dstMask
    FieldSpecEncoder {
        ie: 210,
        length: 2,
        encoder: enc_zero,
    },
];

// -------------------------------------------------------------------
// NetFlow v1 / v5: Fixed Export
// -------------------------------------------------------------------

fn send_fixed_flow(sp: &mut SendParameter, version: u16) -> i32 {
    let tail_fields = if version == 1 {
        &FIELD_NETFLOWV1_TAIL[..]
    } else {
        &FIELD_NETFLOWV5_TAIL[..]
    };
    let maxflows = if version == 1 { 24 } else { 30 };

    let mut packet = vec![0u8; 1500];
    let mut num_packets = 0;
    let mut offset = 0;
    let mut j = 0;

    for flow in sp.flows {
        if flow.key.af != libc::AF_INET as u16 {
            continue;
        }

        let need = (flow.octets[0] > 0) as usize + (flow.octets[1] > 0) as usize;
        if need == 0 {
            continue;
        }

        if j + need > maxflows {
            if send_fixed_packet(sp, &mut packet, offset, j as u16) < 0 {
                return -1;
            }
            j = 0;
            num_packets += 1;
        }

        if j == 0 {
            packet.clear();
            offset = export_build_flow_header(&mut packet, version, sp.param);
            packet.resize(1500, 0);
        }

        for k in 0..2 {
            if flow.octets[k] == 0 {
                continue;
            }
            let ctx = ExportCtx { sp, flow, i: k };
            offset = emit_group(&FIELD_NETFLOW_V1V5_COMMON, &mut packet, offset, &ctx);
            offset = emit_group(tail_fields, &mut packet, offset, &ctx);
            j += 1;
        }
    }

    if j != 0 {
        if send_fixed_packet(sp, &mut packet, offset, j as u16) < 0 {
            return -1;
        }
        num_packets += 1;
    }

    sp.param.packets_sent += num_packets as u64;

    num_packets
}

fn send_fixed_packet(sp: &mut SendParameter, packet: &mut [u8], offset: usize, count: u16) -> i32 {
    sp.param.records_sent += count as u64;
    let count_bytes = count.to_be_bytes();
    packet[2..4].copy_from_slice(&count_bytes);
    log::debug!("Sending flow packet len = {offset}");
    if sp
        .target
        .send_multi_destinations(&packet[..offset])
        .is_err()
    {
        return -1;
    }
    sp.param.flows_exported += count as u64;
    0
}

pub fn send_netflow_v1(sp: &mut SendParameter) -> i32 {
    send_fixed_flow(sp, 1)
}

pub fn send_netflow_v5(sp: &mut SendParameter) -> i32 {
    send_fixed_flow(sp, 5)
}
