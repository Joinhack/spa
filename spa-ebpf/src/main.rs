#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    helpers::bpf_ktime_get_ns,
    macros::{map, xdp},
    maps::{Array, HashMap, RingBuf},
    programs::XdpContext,
};
use spa_common::{
    CFG_ENFORCE, CFG_L1_KEY_HIGH, CFG_L1_KEY_LOW, CFG_PROTECTED_PORT, CFG_SPA_PORT, MAX_GRANTS,
    PACKET_LEN, RINGBUF_SIZE, SPA_MAGIC, SPA_VERSION, SpaEvent,
};

#[map]
static SPA_CONFIG: Array<u32> = Array::with_max_entries(spa_common::CFG_LEN, 0);

#[map]
static SPA_ALLOWED: HashMap<u32, u64> = HashMap::with_max_entries(MAX_GRANTS, 0);

#[map]
static SPA_EVENTS: RingBuf = RingBuf::with_byte_size(RINGBUF_SIZE, 0);

const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const ETH_HLEN: usize = 14;
const UDP_HLEN: usize = 8;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_ACK: u8 = 0x10;

#[repr(C)]
#[derive(Copy, Clone)]
struct EthHdr {
    dst: [u8; 6],
    src: [u8; 6],
    proto: u16,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct IpHdr {
    ver_ihl: u8,
    tos: u8,
    tot_len: u16,
    id: u16,
    frag_off: u16,
    ttl: u8,
    protocol: u8,
    check: u16,
    src_addr: u32,
    dst_addr: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct UdpHdr {
    source: u16,
    dest: u16,
    len: u16,
    check: u16,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct TcpHdr {
    source: u16,
    dest: u16,
    seq: u32,
    ack_seq: u32,
    doff_res: u8,
    flags: u8,
    window: u16,
    check: u16,
    urg_ptr: u16,
}

#[xdp]
pub fn spa_xdp(ctx: XdpContext) -> u32 {
    match try_spa_xdp(&ctx) {
        Ok(action) => action,
        // Malformed packets are passed through: this program only ever gates
        // traffic to the configured ports, never arbitrary traffic.
        Err(_) => xdp_action::XDP_PASS,
    }
}

fn try_spa_xdp(ctx: &XdpContext) -> core::result::Result<u32, ()> {
    let eth: EthHdr = unsafe { core::ptr::read_unaligned(ptr_at::<EthHdr>(ctx, 0)?) };
    if u16::from_be(eth.proto) != ETH_P_IP {
        return Ok(xdp_action::XDP_PASS);
    }

    let ip: IpHdr = unsafe { core::ptr::read_unaligned(ptr_at::<IpHdr>(ctx, ETH_HLEN)?) };
    let ihl = ((ip.ver_ihl & 0x0f) as usize) * 4;
    if ihl < 20 {
        return Ok(xdp_action::XDP_PASS);
    }
    // Canonical network-order u32, the same encoding userspace uses as map key.
    let src = u32::from_be(ip.src_addr);
    let l4 = ETH_HLEN + ihl;

    let spa_port = SPA_CONFIG.get(CFG_SPA_PORT).copied().unwrap_or(0) as u16;
    let protected_port = SPA_CONFIG.get(CFG_PROTECTED_PORT).copied().unwrap_or(0) as u16;
    let enforce = SPA_CONFIG.get(CFG_ENFORCE).copied().unwrap_or(0);

    if ip.protocol == IPPROTO_UDP {
        let udp: UdpHdr = unsafe { core::ptr::read_unaligned(ptr_at::<UdpHdr>(ctx, l4)?) };
        if spa_port != 0 && u16::from_be(udp.dest) == spa_port {
            // SPA packets never reach the network stack, whether valid or not.
            let _ = handle_spa(ctx, src, l4 + UDP_HLEN);
            return Ok(xdp_action::XDP_DROP);
        }
        return Ok(xdp_action::XDP_PASS);
    }

    if enforce != 0 && ip.protocol == IPPROTO_TCP {
        let tcp: TcpHdr = unsafe { core::ptr::read_unaligned(ptr_at::<TcpHdr>(ctx, l4)?) };
        if protected_port != 0 && u16::from_be(tcp.dest) == protected_port {
            // Only gate new connections (bare SYN). Established traffic and
            // non-SYN packets are left alone so existing sessions survive.
            if tcp.flags & TCP_FLAG_SYN != 0 && tcp.flags & TCP_FLAG_ACK == 0 && !is_allowed(src) {
                return Ok(xdp_action::XDP_DROP);
            }
        }
    }

    Ok(xdp_action::XDP_PASS)
}

fn handle_spa(ctx: &XdpContext, src: u32, offset: usize) -> core::result::Result<(), ()> {
    let ptr = unsafe { ptr_at::<[u8; PACKET_LEN]>(ctx, offset)? };
    let mut event = SpaEvent {
        src_ip: src,
        packet: [0u8; PACKET_LEN],
    };
    unsafe {
        core::ptr::copy_nonoverlapping(ptr.cast::<u8>(), event.packet.as_mut_ptr(), PACKET_LEN);
    }

    if event.packet[0..4] != SPA_MAGIC || event.packet[4] != SPA_VERSION {
        return Ok(());
    }

    // L1: cheap keyed tag, keeps unauthenticated floods out of the userspace
    // HMAC path. L2 (HMAC-SHA256, timestamp, nonce) is done by the daemon.
    let key = l1_key();
    if spa_common::read_u64_le(&event.packet, spa_common::L1_TAG_OFFSET)
        != spa_common::l1_tag(key, &event.packet)
    {
        return Ok(());
    }

    // If the ring buffer is full the event is dropped; the client can retry.
    let _ = SPA_EVENTS.output::<SpaEvent>(&event, 0);
    Ok(())
}

fn l1_key() -> u64 {
    let low = SPA_CONFIG.get(CFG_L1_KEY_LOW).copied().unwrap_or(0) as u64;
    let high = SPA_CONFIG.get(CFG_L1_KEY_HIGH).copied().unwrap_or(0) as u64;
    (high << 32) | low
}

fn is_allowed(src: u32) -> bool {
    if let Some(expiry) = unsafe { SPA_ALLOWED.get(&src) } {
        // u64::MAX marks the operator's permanent safety grant.
        return *expiry == u64::MAX || *expiry > unsafe { bpf_ktime_get_ns() };
    }
    false
}

#[inline(always)]
unsafe fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> core::result::Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = core::mem::size_of::<T>();
    if start
        .checked_add(offset)
        .and_then(|p| p.checked_add(len))
        .map_or(true, |p_end| p_end > end)
    {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
