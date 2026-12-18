//! Streaming classic PCAP and PCAPNG container parsers with link, network, and transport decoding.

use std::{
    fs::File,
    io::{BufReader, Read},
    net::{Ipv4Addr, Ipv6Addr},
};

use crate::{
    ArtifactSink, ParseContext, ParseStats, PluginError,
    protocols::{CaptureDissector, DecodedPacket, Transport},
    time::format_epoch_utc,
};

const READ_BUF_BYTES: usize = 64 * 1024;
const MAX_PACKET_BYTES: usize = 16 * 1024 * 1024;
const MAX_PCAPNG_BLOCK_BYTES: usize = 32 * 1024 * 1024;
const MAX_INTERFACES_PER_SECTION: usize = 4_096;

const LINKTYPE_NULL: u32 = 0;
const LINKTYPE_ETHERNET: u32 = 1;
const LINKTYPE_RAW_ALT: u32 = 12;
const LINKTYPE_RAW: u32 = 101;
const LINKTYPE_LINUX_SLL: u32 = 113;
const LINKTYPE_IPV4: u32 = 228;
const LINKTYPE_IPV6: u32 = 229;
const LINKTYPE_LINUX_SLL2: u32 = 276;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Endian {
    Big,
    Little,
}

impl Endian {
    fn u16(self, b: &[u8]) -> u16 {
        match self {
            Self::Big => u16::from_be_bytes([b[0], b[1]]),
            Self::Little => u16::from_le_bytes([b[0], b[1]]),
        }
    }

    fn u32(self, b: &[u8]) -> u32 {
        match self {
            Self::Big => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            Self::Little => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        }
    }

    fn i64(self, b: &[u8]) -> i64 {
        match self {
            Self::Big => i64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            Self::Little => i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        }
    }
}

/// Stream and dissect a classic PCAP capture file (microsecond or nanosecond, LE or BE).
pub(crate) fn parse_pcap(
    file: &mut File,
    ctx: &ParseContext<'_>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let mut reader = BufReader::with_capacity(READ_BUF_BYTES, file.take(ctx.config.max_input_bytes));
    let mut global_hdr = [0u8; 24];
    if !read_exact_or_eof(&mut reader, &mut global_hdr)? {
        return Err(PluginError::MalformedInput("truncated PCAP global header"));
    }

    let (endian, nanosecond) = match [global_hdr[0], global_hdr[1], global_hdr[2], global_hdr[3]] {
        [0xa1, 0xb2, 0xc3, 0xd4] => (Endian::Big, false),
        [0xd4, 0xc3, 0xb2, 0xa1] => (Endian::Little, false),
        [0xa1, 0xb2, 0x3c, 0x4d] => (Endian::Big, true),
        [0x4d, 0x3c, 0xb2, 0xa1] => (Endian::Little, true),
        _ => return Err(PluginError::MalformedInput("invalid PCAP magic bytes")),
    };

    let link_type = endian.u32(&global_hdr[20..24]) & 0x0fff_ffff;
    let mut dissector = CaptureDissector::new("pcap");
    let mut pkt_hdr = [0u8; 16];
    let mut pkt_buf = Vec::new();
    let mut packet_number: u64 = 0;

    loop {
        ctx.check_cancelled()?;
        match read_exact_status(&mut reader, &mut pkt_hdr)? {
            ReadStatus::Eof => break,
            ReadStatus::Truncated => {
                stats.warnings = stats.warnings.saturating_add(1);
                break;
            }
            ReadStatus::Full => {}
        }

        let ts_sec = endian.u32(&pkt_hdr[0..4]);
        let ts_subsec = endian.u32(&pkt_hdr[4..8]);
        let incl_len = endian.u32(&pkt_hdr[8..12]) as usize;

        if incl_len > MAX_PACKET_BYTES {
            stats.warnings = stats.warnings.saturating_add(1);
            break;
        }

        pkt_buf.resize(incl_len, 0);
        if read_exact_status(&mut reader, &mut pkt_buf)? != ReadStatus::Full {
            stats.warnings = stats.warnings.saturating_add(1);
            break;
        }

        packet_number = packet_number.saturating_add(1);
        if packet_number as usize > ctx.config.max_packets {
            return Err(PluginError::PacketLimit(ctx.config.max_packets));
        }
        stats.packets = packet_number;

        let timestamp = if nanosecond {
            format_epoch_utc(i64::from(ts_sec), ts_subsec)
        } else {
            ts_subsec
                .checked_mul(1_000)
                .and_then(|ns| format_epoch_utc(i64::from(ts_sec), ns))
        };

        if let Some(decoded) = decode_frame(link_type, &pkt_buf, packet_number, timestamp) {
            dissector.process_packet(&decoded, ctx, stats, sink)?;
        }
    }

    dissector.flush(ctx, stats, sink)?;
    Ok(())
}

#[derive(Clone, Copy)]
enum TsResolution {
    Decimal(u8),
    Binary(u8),
}

#[derive(Clone, Copy)]
struct InterfaceDesc {
    link_type: u32,
    snap_len: u32,
    ts_resol: TsResolution,
    ts_offset: i64,
}

impl InterfaceDesc {
    fn format_timestamp(self, ts_high: u32, ts_low: u32) -> Option<String> {
        let raw = (u64::from(ts_high) << 32) | u64::from(ts_low);
        let (secs_delta, nanos) = match self.ts_resol {
            TsResolution::Decimal(exp) => {
                let exp = exp.min(9);
                let divisor = 10u64.pow(u32::from(exp));
                let secs = (raw / divisor) as i64;
                let rem = raw % divisor;
                let nanos = ((u128::from(rem) * 1_000_000_000u128) / u128::from(divisor)) as u32;
                (secs, nanos)
            }
            TsResolution::Binary(exp) => {
                let exp = exp.min(32);
                let divisor = 1u64 << exp;
                let secs = (raw / divisor) as i64;
                let rem = raw % divisor;
                let nanos = ((u128::from(rem) * 1_000_000_000u128) / u128::from(divisor)) as u32;
                (secs, nanos)
            }
        };
        let total_secs = secs_delta.checked_add(self.ts_offset)?;
        format_epoch_utc(total_secs, nanos)
    }
}

/// Stream and dissect a PCAPNG capture file (SHB, IDB, EPB, SPB).
pub(crate) fn parse_pcapng(
    file: &mut File,
    ctx: &ParseContext<'_>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let mut reader = BufReader::with_capacity(READ_BUF_BYTES, file.take(ctx.config.max_input_bytes));
    let mut dissector = CaptureDissector::new("pcapng");
    let mut endian: Option<Endian> = None;
    let mut interfaces: Vec<InterfaceDesc> = Vec::new();
    let mut body_buf = Vec::new();
    let mut packet_number: u64 = 0;
    let mut saw_shb = false;

    loop {
        ctx.check_cancelled()?;
        let mut head = [0u8; 8];
        match read_exact_status(&mut reader, &mut head)? {
            ReadStatus::Eof => break,
            ReadStatus::Truncated => {
                stats.warnings = stats.warnings.saturating_add(1);
                break;
            }
            ReadStatus::Full => {}
        }

        // Section Header Block (0x0a0d0d0a) defines section endianness at bytes 8..12.
        if head[0..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
            let mut bom = [0u8; 4];
            if read_exact_status(&mut reader, &mut bom)? != ReadStatus::Full {
                stats.warnings = stats.warnings.saturating_add(1);
                break;
            }
            let sec_endian = match bom {
                [0x4d, 0x3c, 0x2b, 0x1a] => Endian::Little,
                [0x1a, 0x2b, 0x3c, 0x4d] => Endian::Big,
                _ => {
                    return Err(PluginError::MalformedInput(
                        "invalid PCAPNG section byte-order magic",
                    ));
                }
            };
            let total_len = sec_endian.u32(&head[4..8]) as usize;
            if total_len < 28 || total_len % 4 != 0 || total_len > MAX_PCAPNG_BLOCK_BYTES {
                return Err(PluginError::MalformedInput(
                    "invalid PCAPNG section header length",
                ));
            }
            let rem_len = total_len - 12;
            body_buf.resize(rem_len, 0);
            if read_exact_status(&mut reader, &mut body_buf)? != ReadStatus::Full {
                stats.warnings = stats.warnings.saturating_add(1);
                break;
            }
            let trailing_len = sec_endian.u32(&body_buf[rem_len - 4..rem_len]) as usize;
            if trailing_len != total_len {
                stats.warnings = stats.warnings.saturating_add(1);
                break;
            }
            endian = Some(sec_endian);
            interfaces.clear();
            saw_shb = true;
            continue;
        }

        let Some(sec_endian) = endian else {
            return Err(PluginError::MalformedInput(
                "PCAPNG block encountered before Section Header Block",
            ));
        };

        let block_type = sec_endian.u32(&head[0..4]);
        let total_len = sec_endian.u32(&head[4..8]) as usize;
        if total_len < 12 || total_len % 4 != 0 || total_len > MAX_PCAPNG_BLOCK_BYTES {
            stats.warnings = stats.warnings.saturating_add(1);
            break;
        }

        let rem_len = total_len - 8;
        body_buf.resize(rem_len, 0);
        if read_exact_status(&mut reader, &mut body_buf)? != ReadStatus::Full {
            stats.warnings = stats.warnings.saturating_add(1);
            break;
        }
        let trailing_len = sec_endian.u32(&body_buf[rem_len - 4..rem_len]) as usize;
        if trailing_len != total_len {
            stats.warnings = stats.warnings.saturating_add(1);
            break;
        }
        let body = &body_buf[..rem_len - 4];

        match block_type {
            0x0000_0001 => {
                // Interface Description Block (IDB)
                if body.len() >= 8 && interfaces.len() < MAX_INTERFACES_PER_SECTION {
                    let link_type = u32::from(sec_endian.u16(&body[0..2]));
                    let snap_len = sec_endian.u32(&body[4..8]);
                    let (ts_resol, ts_offset) = parse_idb_options(&body[8..], sec_endian);
                    interfaces.push(InterfaceDesc {
                        link_type,
                        snap_len,
                        ts_resol,
                        ts_offset,
                    });
                } else {
                    stats.warnings = stats.warnings.saturating_add(1);
                }
            }
            0x0000_0006 => {
                // Enhanced Packet Block (EPB)
                if body.len() < 20 {
                    stats.warnings = stats.warnings.saturating_add(1);
                    continue;
                }
                let iface_id = sec_endian.u32(&body[0..4]) as usize;
                let ts_high = sec_endian.u32(&body[4..8]);
                let ts_low = sec_endian.u32(&body[8..12]);
                let cap_len = sec_endian.u32(&body[12..16]) as usize;

                let Some(&iface) = interfaces.get(iface_id) else {
                    stats.warnings = stats.warnings.saturating_add(1);
                    continue;
                };
                if 20 + cap_len > body.len() {
                    stats.warnings = stats.warnings.saturating_add(1);
                    continue;
                }

                packet_number = packet_number.saturating_add(1);
                if packet_number as usize > ctx.config.max_packets {
                    return Err(PluginError::PacketLimit(ctx.config.max_packets));
                }
                stats.packets = packet_number;

                let timestamp = iface.format_timestamp(ts_high, ts_low);
                let frame = &body[20..20 + cap_len];
                if let Some(decoded) =
                    decode_frame(iface.link_type, frame, packet_number, timestamp)
                {
                    dissector.process_packet(&decoded, ctx, stats, sink)?;
                }
            }
            0x0000_0003 => {
                // Simple Packet Block (SPB)
                if body.len() < 4 {
                    stats.warnings = stats.warnings.saturating_add(1);
                    continue;
                }
                let Some(&iface) = interfaces.first() else {
                    stats.warnings = stats.warnings.saturating_add(1);
                    continue;
                };
                let orig_len = sec_endian.u32(&body[0..4]) as usize;
                let avail = body.len() - 4;
                let cap_len = if iface.snap_len > 0 {
                    orig_len.min(iface.snap_len as usize).min(avail)
                } else {
                    orig_len.min(avail)
                };

                packet_number = packet_number.saturating_add(1);
                if packet_number as usize > ctx.config.max_packets {
                    return Err(PluginError::PacketLimit(ctx.config.max_packets));
                }
                stats.packets = packet_number;

                let frame = &body[4..4 + cap_len];
                if let Some(decoded) = decode_frame(iface.link_type, frame, packet_number, None) {
                    dissector.process_packet(&decoded, ctx, stats, sink)?;
                }
            }
            _ => {
                // Safely skip non-packet blocks (ISB, NRB, Custom, etc.).
            }
        }
    }

    if !saw_shb {
        return Err(PluginError::MalformedInput("missing PCAPNG Section Header Block"));
    }

    dissector.flush(ctx, stats, sink)?;
    Ok(())
}

fn parse_idb_options(opts: &[u8], endian: Endian) -> (TsResolution, i64) {
    let mut ts_resol = TsResolution::Decimal(6);
    let mut ts_offset: i64 = 0;
    let mut pos = 0usize;

    for _ in 0..128 {
        if pos + 4 > opts.len() {
            break;
        }
        let code = endian.u16(&opts[pos..pos + 2]);
        let len = endian.u16(&opts[pos + 2..pos + 4]) as usize;
        pos += 4;
        if code == 0 {
            break;
        }
        if pos + len > opts.len() {
            break;
        }
        let val = &opts[pos..pos + len];
        match code {
            9 if !val.is_empty() => {
                let raw = val[0];
                if (raw & 0x80) == 0 {
                    ts_resol = TsResolution::Decimal(raw);
                } else {
                    ts_resol = TsResolution::Binary(raw & 0x7f);
                }
            }
            14 if val.len() == 8 => {
                ts_offset = endian.i64(val);
            }
            _ => {}
        }
        let padded = (len + 3) & !3;
        pos = pos.saturating_add(padded);
    }

    (ts_resol, ts_offset)
}

// ---------------------------------------------------------------------------
// Link, Network, and Transport Layer Decoding
// ---------------------------------------------------------------------------

enum NetworkSlice<'a> {
    Ipv4(&'a [u8]),
    Ipv6(&'a [u8]),
}

fn decode_frame<'a>(
    link_type: u32,
    frame: &'a [u8],
    packet_number: u64,
    timestamp: Option<String>,
) -> Option<DecodedPacket<'a>> {
    let net = decode_link_layer(link_type, frame)?;
    match net {
        NetworkSlice::Ipv4(pkt) => decode_ipv4(pkt, packet_number, timestamp),
        NetworkSlice::Ipv6(pkt) => decode_ipv6(pkt, packet_number, timestamp),
    }
}

fn decode_link_layer(link_type: u32, frame: &[u8]) -> Option<NetworkSlice<'_>> {
    match link_type {
        LINKTYPE_ETHERNET => {
            if frame.len() < 14 {
                return None;
            }
            let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
            peel_ethertype(ethertype, &frame[14..])
        }
        LINKTYPE_RAW | LINKTYPE_RAW_ALT | LINKTYPE_IPV4 | LINKTYPE_IPV6 => {
            let first = *frame.first()?;
            match first >> 4 {
                4 => Some(NetworkSlice::Ipv4(frame)),
                6 => Some(NetworkSlice::Ipv6(frame)),
                _ => None,
            }
        }
        LINKTYPE_LINUX_SLL => {
            if frame.len() < 16 {
                return None;
            }
            let proto = u16::from_be_bytes([frame[14], frame[15]]);
            peel_ethertype(proto, &frame[16..])
        }
        LINKTYPE_LINUX_SLL2 => {
            if frame.len() < 20 {
                return None;
            }
            let proto = u16::from_be_bytes([frame[0], frame[1]]);
            peel_ethertype(proto, &frame[20..])
        }
        LINKTYPE_NULL => {
            if frame.len() < 4 {
                return None;
            }
            let fam_le = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
            let fam_be = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
            if fam_le == 2 || fam_be == 2 {
                Some(NetworkSlice::Ipv4(&frame[4..]))
            } else if matches!(fam_le, 10 | 24 | 28 | 30) || matches!(fam_be, 10 | 24 | 28 | 30) {
                Some(NetworkSlice::Ipv6(&frame[4..]))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn peel_ethertype(mut ethertype: u16, mut payload: &[u8]) -> Option<NetworkSlice<'_>> {
    for _ in 0..4 {
        if matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
            if payload.len() < 4 {
                return None;
            }
            ethertype = u16::from_be_bytes([payload[2], payload[3]]);
            payload = &payload[4..];
        } else {
            break;
        }
    }
    match ethertype {
        0x0800 => Some(NetworkSlice::Ipv4(payload)),
        0x86dd => Some(NetworkSlice::Ipv6(payload)),
        _ => None,
    }
}

fn decode_ipv4(
    pkt: &[u8],
    packet_number: u64,
    timestamp: Option<String>,
) -> Option<DecodedPacket<'_>> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ihl > pkt.len() {
        return None;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let slice_end = if total_len >= ihl && total_len <= pkt.len() {
        total_len
    } else {
        pkt.len()
    };
    let frag_offset = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;
    if frag_offset != 0 {
        return None;
    }
    let proto = pkt[9];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]).to_string();
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]).to_string();
    decode_transport(
        proto,
        &pkt[ihl..slice_end],
        src_ip,
        dst_ip,
        packet_number,
        timestamp,
    )
}

fn decode_ipv6(
    pkt: &[u8],
    packet_number: u64,
    timestamp: Option<String>,
) -> Option<DecodedPacket<'_>> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let slice_end = if payload_len > 0 && 40 + payload_len <= pkt.len() {
        40 + payload_len
    } else {
        pkt.len()
    };
    let src_octets: [u8; 16] = pkt[8..24].try_into().ok()?;
    let dst_octets: [u8; 16] = pkt[24..40].try_into().ok()?;
    let src_ip = Ipv6Addr::from(src_octets).to_string();
    let dst_ip = Ipv6Addr::from(dst_octets).to_string();

    let mut next_hdr = pkt[6];
    let mut offset = 40usize;
    for _ in 0..8 {
        match next_hdr {
            6 | 17 => break,
            // Hop-by-Hop (0), Routing (43), Destination Options (60)
            0 | 43 | 60 => {
                if offset + 2 > slice_end {
                    return None;
                }
                let ext_len = (pkt[offset + 1] as usize + 1) * 8;
                next_hdr = pkt[offset];
                offset = offset.checked_add(ext_len)?;
                if offset > slice_end {
                    return None;
                }
            }
            // Fragment Header (44)
            44 => {
                if offset + 8 > slice_end {
                    return None;
                }
                let frag_off = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]) >> 3;
                if frag_off != 0 {
                    return None;
                }
                next_hdr = pkt[offset];
                offset += 8;
            }
            _ => return None,
        }
    }

    decode_transport(
        next_hdr,
        &pkt[offset..slice_end],
        src_ip,
        dst_ip,
        packet_number,
        timestamp,
    )
}

fn decode_transport(
    proto: u8,
    segment: &[u8],
    src_ip: String,
    dst_ip: String,
    packet_number: u64,
    timestamp: Option<String>,
) -> Option<DecodedPacket<'_>> {
    match proto {
        17 => {
            // UDP
            if segment.len() < 8 {
                return None;
            }
            let src_port = u16::from_be_bytes([segment[0], segment[1]]);
            let dst_port = u16::from_be_bytes([segment[2], segment[3]]);
            let udp_len = u16::from_be_bytes([segment[4], segment[5]]) as usize;
            let end = if udp_len >= 8 && udp_len <= segment.len() {
                udp_len
            } else {
                segment.len()
            };
            Some(DecodedPacket {
                packet_number,
                timestamp,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                transport: Transport::Udp,
                payload: &segment[8..end],
            })
        }
        6 => {
            // TCP
            if segment.len() < 20 {
                return None;
            }
            let src_port = u16::from_be_bytes([segment[0], segment[1]]);
            let dst_port = u16::from_be_bytes([segment[2], segment[3]]);
            let data_offset = ((segment[12] >> 4) as usize) * 4;
            if data_offset < 20 || data_offset > segment.len() {
                return None;
            }
            Some(DecodedPacket {
                packet_number,
                timestamp,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                transport: Transport::Tcp,
                payload: &segment[data_offset..],
            })
        }
        _ => None,
    }
}

#[derive(PartialEq, Eq)]
enum ReadStatus {
    Full,
    Eof,
    Truncated,
}

fn read_exact_status<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<ReadStatus, PluginError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            return if filled == 0 {
                Ok(ReadStatus::Eof)
            } else {
                Ok(ReadStatus::Truncated)
            };
        }
        filled += n;
    }
    Ok(ReadStatus::Full)
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<bool, PluginError> {
    Ok(read_exact_status(reader, buf)? == ReadStatus::Full)
}
