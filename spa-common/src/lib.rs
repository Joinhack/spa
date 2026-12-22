#![no_std]

pub const SPA_MAGIC: [u8; 4] = *b"SPX1";
pub const SPA_VERSION: u8 = 1;
pub const MSG_KNOCK: u8 = 1;

// UDP payload layout (fixed size, 80 bytes):
//   0..4    magic              "SPX1"
//   4       version            u8
//   5       message type       u8
//   6..14   timestamp          u64, big endian, unix seconds
//   14..30  nonce              [u8; 16]
//   30..34  access_ip          u32, big endian (canonical network order)
//   34..36  duration           u16, big endian, requested grant seconds
//   36..40  reserved           u32, must be zero
//   40..48  l1_tag             u64, little endian, keyed fast tag (anti-flood only)
//   48..80  hmac               [u8; 32], HMAC-SHA256 over bytes 0..48
pub const OFF_TIMESTAMP: usize = 6;
pub const OFF_NONCE: usize = 14;
pub const OFF_ACCESS_IP: usize = 30;
pub const OFF_DURATION: usize = 34;
pub const BODY_LEN: usize = 40;
pub const L1_TAG_OFFSET: usize = BODY_LEN;
pub const HMAC_OFFSET: usize = 48;
pub const HMAC_LEN: usize = 32;
pub const PACKET_LEN: usize = 80;

// eBPF map sizes. RINGBUF_SIZE must be a power-of-two multiple of the page size.
pub const MAX_GRANTS: u32 = 4096;
pub const RINGBUF_SIZE: u32 = 256 * 1024;

// SPA_CONFIG array indices (values are u32).
pub const CFG_SPA_PORT: u32 = 0;
pub const CFG_PROTECTED_PORT: u32 = 1;
pub const CFG_ENFORCE: u32 = 2;
pub const CFG_L1_KEY_LOW: u32 = 3;
pub const CFG_L1_KEY_HIGH: u32 = 4;
pub const CFG_LEN: u32 = 5;

// Ring buffer event sent from the XDP program to userspace.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct SpaEvent {
    pub src_ip: u32,
    pub packet: [u8; PACKET_LEN],
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for SpaEvent {}

/// A cheap keyed tag used only to keep unauthenticated floods away from the
/// userspace HMAC path. It is NOT an authentication mechanism; the real
/// authentication is HMAC-SHA256 over bytes 0..48.
pub fn l1_tag(key: u64, packet: &[u8; PACKET_LEN]) -> u64 {
    let mut h = key ^ 0x9e37_79b9_7f4a_7c15;
    let mut i = 0;
    while i < BODY_LEN {
        let mut w = 0u64;
        let mut j = 0;
        while j < 8 {
            w |= (packet[i + j] as u64) << (8 * j);
            j += 1;
        }
        h = (h ^ w).wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;
        i += 8;
    }
    h
}

pub fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    let mut out = 0u64;
    let mut i = 0;
    while i < 8 {
        out |= (bytes[offset + i] as u64) << (8 * i);
        i += 1;
    }
    out
}
