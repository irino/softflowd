#![allow(non_snake_case)]
#![allow(dead_code)]

use crate::common::Flow;
use crate::exporter::SendParameter;
use crate::exporter::export_common::{
    conv_unix_to_ntp, interface_name_field, ipfix_flow_direction,
};
use std::net::{IpAddr, SocketAddr};

pub struct ExportCtx<'a> {
    pub sp: &'a SendParameter<'a>,
    pub flow: &'a Flow,
    pub i: usize,
}

pub type EncoderFn = fn(dst: &mut [u8], length: usize, ctx: &ExportCtx);

#[derive(Clone, Copy)]
pub struct FieldSpecEncoder {
    pub ie: u16,
    pub length: usize,
    pub encoder: EncoderFn,
}

// -------------------------------------------------------------------
// Encoders matching C export.c
// -------------------------------------------------------------------

pub(super) fn enc_zero(dst: &mut [u8], _length: usize, _ctx: &ExportCtx) {
    dst.fill(0);
}

pub(super) fn enc_octetDeltaCount(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let bytes = ctx.flow.octets[ctx.i].to_be_bytes();
    dst[..4].copy_from_slice(&bytes);
}

pub(super) fn enc_packetDeltaCount(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let bytes = ctx.flow.packets[ctx.i].to_be_bytes();
    dst[..4].copy_from_slice(&bytes);
}

pub(super) fn enc_protocolIdentifier(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    dst[0] = ctx.flow.key.protocol;
}

pub(super) fn enc_ipClassOfService(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    dst[0] = ctx.flow.tos[ctx.i];
}

pub(super) fn enc_tcpControlBits(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    dst[0] = ctx.flow.tcp_flags[ctx.i];
}

pub(super) fn enc_sourceTransportPort(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let bytes = ctx.flow.key.port[ctx.i].to_be_bytes();
    dst[..2].copy_from_slice(&bytes);
}

pub(super) fn enc_destinationTransportPort(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let bytes = ctx.flow.key.port[ctx.i ^ 1].to_be_bytes();
    dst[..2].copy_from_slice(&bytes);
}

pub(super) fn enc_icmpTypeCode(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let bytes = ctx.flow.key.port[ctx.i ^ 1].to_be_bytes();
    dst[..2].copy_from_slice(&bytes);
}

pub(super) fn enc_sourceIPv4Address(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    if let IpAddr::V4(ipv4) = ctx.flow.key.addr[ctx.i] {
        dst[..4].copy_from_slice(&ipv4.octets());
    } else {
        dst[..4].fill(0);
    }
}

pub(super) fn enc_destinationIPv4Address(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    if let IpAddr::V4(ipv4) = ctx.flow.key.addr[ctx.i ^ 1] {
        dst[..4].copy_from_slice(&ipv4.octets());
    } else {
        dst[..4].fill(0);
    }
}

pub(super) fn enc_sourceIPv6Address(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    if let IpAddr::V6(ipv6) = ctx.flow.key.addr[ctx.i] {
        dst[..16].copy_from_slice(&ipv6.octets());
    } else {
        dst[..16].fill(0);
    }
}

pub(super) fn enc_destinationIPv6Address(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    if let IpAddr::V6(ipv6) = ctx.flow.key.addr[ctx.i ^ 1] {
        dst[..16].copy_from_slice(&ipv6.octets());
    } else {
        dst[..16].fill(0);
    }
}

pub(super) fn enc_sourceMacAddress(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    dst[..6].copy_from_slice(&ctx.flow.key.ethermac[ctx.i]);
}

pub(super) fn enc_postDestinationMacAddress(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    dst[..6].copy_from_slice(&ctx.flow.key.ethermac[ctx.i ^ 1]);
}

pub(super) fn enc_ifidx16(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let bytes = ctx.sp.ifidx.to_be_bytes();
    dst[..2].copy_from_slice(&bytes);
}

pub(super) fn enc_ifidx32(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let bytes = (ctx.sp.ifidx as u32).to_be_bytes();
    dst[..4].copy_from_slice(&bytes);
}

pub(super) fn enc_flowStartSysUpTime(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let sub = ctx.flow.flow_start.sub_ms(&ctx.sp.param.system_boot_time);
    dst[..4].copy_from_slice(&sub.to_be_bytes());
}

pub(super) fn enc_flowEndSysUpTime(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let sub = ctx.flow.flow_last.sub_ms(&ctx.sp.param.system_boot_time);
    dst[..4].copy_from_slice(&sub.to_be_bytes());
}

pub(super) fn enc_flowStartSeconds(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let s = ctx.flow.flow_start.tv_sec as u32;
    dst[..4].copy_from_slice(&s.to_be_bytes());
}

pub(super) fn enc_flowEndSeconds(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let s = ctx.flow.flow_last.tv_sec as u32;
    dst[..4].copy_from_slice(&s.to_be_bytes());
}

pub(super) fn enc_flowStartMilliSeconds(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let ms =
        (ctx.flow.flow_start.tv_sec as u64) * 1000 + (ctx.flow.flow_start.tv_usec as u64) / 1000;
    dst[..8].copy_from_slice(&ms.to_be_bytes());
}

pub(super) fn enc_flowEndMilliSeconds(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let ms = (ctx.flow.flow_last.tv_sec as u64) * 1000 + (ctx.flow.flow_last.tv_usec as u64) / 1000;
    dst[..8].copy_from_slice(&ms.to_be_bytes());
}

pub(super) fn enc_flowStartMicroSeconds(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let ntp = conv_unix_to_ntp(ctx.flow.flow_start);
    let val = ((ntp.second as u64) << 32) | (ntp.fraction as u64);
    dst[..8].copy_from_slice(&val.to_be_bytes());
}

pub(super) fn enc_flowEndMicroSeconds(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let ntp = conv_unix_to_ntp(ctx.flow.flow_last);
    let val = ((ntp.second as u64) << 32) | (ntp.fraction as u64);
    dst[..8].copy_from_slice(&val.to_be_bytes());
}

pub(super) fn enc_flowEndReason(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    dst[0] = ctx.flow.flow_end_reason;
}

pub(super) fn enc_vlanId(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let bytes = ctx.flow.key.vlanid[ctx.i].to_be_bytes();
    dst[..2].copy_from_slice(&bytes);
}

pub(super) fn enc_postVlanId(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let bytes = ctx.flow.key.vlanid[ctx.i ^ 1].to_be_bytes();
    dst[..2].copy_from_slice(&bytes);
}

pub(super) fn enc_interfaceName(dst: &mut [u8], length: usize, ctx: &ExportCtx) {
    let field = interface_name_field(&ctx.sp.param.interface_name);
    let n = length.min(field.len()).min(dst.len());
    dst[..n].copy_from_slice(&field[..n]);
}

pub(super) fn enc_nf9OptionScopeInterface(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let bytes = (ctx.sp.ifidx as u32).to_be_bytes();
    dst[..4].copy_from_slice(&bytes);
}

pub(super) fn enc_samplingInterval(dst: &mut [u8], length: usize, ctx: &ExportCtx) {
    let rate = if ctx.sp.param.sample_rate > 1 {
        ctx.sp.param.sample_rate
    } else {
        1
    };
    let bytes = rate.to_be_bytes();
    let n = length.min(4);
    dst[..n].copy_from_slice(&bytes[4 - n..]);
}

pub(super) fn enc_systemInitTimeMilliseconds(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let ms = (ctx.sp.param.system_boot_time.tv_sec as u64) * 1000
        + (ctx.sp.param.system_boot_time.tv_usec as u64) / 1000;
    dst[..8].copy_from_slice(&ms.to_be_bytes());
}

pub(super) fn enc_meteringProcessId(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    let bytes = ctx.sp.param.metering_process_id.to_be_bytes();
    dst[..4].copy_from_slice(&bytes);
}

pub(super) fn enc_samplingPacketInterval(dst: &mut [u8], length: usize, _ctx: &ExportCtx) {
    // RFC 5477 8.2.2: the number of packets that are consecutively sampled.
    // Sampling 1 in N packets is an interval of 1 and a space of N - 1.
    let bytes = 1u32.to_be_bytes();
    let n = length.min(4);
    dst[..n].copy_from_slice(&bytes[4 - n..]);
}

pub(super) fn enc_samplingPacketSpace(dst: &mut [u8], length: usize, ctx: &ExportCtx) {
    let space = if ctx.sp.param.sample_rate > 0 {
        ctx.sp.param.sample_rate - 1
    } else {
        0
    };
    let bytes = space.to_be_bytes();
    let n = length.min(4);
    dst[..n].copy_from_slice(&bytes[4 - n..]);
}

pub(super) fn enc_selectorAlgorithm(dst: &mut [u8], length: usize, _ctx: &ExportCtx) {
    let bytes = 1u16.to_be_bytes(); // systematic count-based
    let n = length.min(2);
    dst[..n].copy_from_slice(&bytes[2 - n..]);
}

pub(super) fn enc_samplingAlgorithm(dst: &mut [u8], _length: usize, _ctx: &ExportCtx) {
    dst[0] = 1; // deterministic
}

/// Writes the address of `-e` for a field of `length` octets (4: IPv4, 16: IPv6): the first address
/// of the list with that family, as the loop of `enc_exporterAddress()` in C.  The field is zero
/// when there is none.
///
/// Original: export.c (`enc_exporterAddress()`, `enc_originalExporterAddress()`)
pub(super) fn write_exporter_address(addrs: &[SocketAddr], dst: &mut [u8], length: usize) {
    dst[..length].fill(0);
    for addr in addrs {
        match addr.ip() {
            IpAddr::V4(v4) if length == 4 => return dst[..4].copy_from_slice(&v4.octets()),
            IpAddr::V6(v6) if length == 16 => return dst[..16].copy_from_slice(&v6.octets()),
            _ => {}
        }
    }
}

pub(super) fn enc_exporterAddress(dst: &mut [u8], length: usize, ctx: &ExportCtx) {
    write_exporter_address(&ctx.sp.param.exporter_addrs, dst, length);
}

pub(super) fn enc_ipVersion(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    dst[0] = if ctx.flow.key.af == libc::AF_INET as u16 {
        4
    } else {
        6
    };
}

pub(super) fn enc_flowDirection(dst: &mut [u8], _length: usize, ctx: &ExportCtx) {
    dst[0] = ipfix_flow_direction(ctx.flow, ctx.i, ctx.sp.param);
}

/// Original: `export_emit_group_enc()` in `export.c`.
pub(super) fn emit_group(
    fields: &[FieldSpecEncoder],
    packet: &mut [u8],
    mut offset: usize,
    ctx: &ExportCtx,
) -> usize {
    for f in fields {
        (f.encoder)(&mut packet[offset..offset + f.length], f.length, ctx);
        offset += f.length;
    }
    offset
}
