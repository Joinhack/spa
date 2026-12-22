//! Cross-platform SPA client primitives.
//!
//! This crate deliberately depends only on `spa-common` (without the `user`
//! feature), so it never pulls in `aya` and builds on macOS / Windows / Linux.
//! It contains the pure-userspace half of SPA: building knock packets, reading
//! the shared key and sending the packet over UDP.

use anyhow::{Context as _, Result, bail};
use clap::Parser;
use hmac::{Hmac, Mac};
use log::{info, warn};
use rand::RngCore as _;
use sha2::Sha256;
use spa_common::{
    HMAC_LEN, HMAC_OFFSET, L1_TAG_OFFSET, MSG_KNOCK, OFF_ACCESS_IP, OFF_DURATION, OFF_NONCE,
    OFF_TIMESTAMP, PACKET_LEN, SPA_MAGIC, SPA_VERSION,
};
use std::{
    fs,
    net::{Ipv4Addr, UdpSocket},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

type HmacSha256 = Hmac<Sha256>;

/// Options for sending a knock. Shared by `spa-knock` and `spa knock`.
#[derive(Debug, Clone, Parser)]
pub struct KnockOpt {
    /// Address of the protected host
    #[arg(short, long)]
    pub server: Ipv4Addr,

    /// UDP port that carries SPA packets
    #[arg(long, default_value_t = 55555)]
    pub spa_port: u16,

    /// File with 64 hex characters (32-byte HMAC key)
    #[arg(long, default_value = "/etc/spa/spa.key")]
    pub key_file: PathBuf,

    /// Requested grant lifetime in seconds (clamped by the daemon)
    #[arg(long, default_value_t = 30)]
    pub duration: u16,

    /// IP to authorize; must match the UDP source. Omit to authorize the source.
    #[arg(long)]
    pub access_ip: Option<Ipv4Addr>,
}

/// Build a knock packet and send it to the SPA port.
pub fn knock(opt: &KnockOpt) -> Result<()> {
    let key = load_key(&opt.key_file)?;
    let packet = build_packet(&key, opt.duration, opt.access_ip)?;
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.send_to(&packet, (opt.server, opt.spa_port))?;
    info!("knock sent to {}:{}", opt.server, opt.spa_port);
    Ok(())
}

/// Construct the fixed 80-byte SPA knock packet.
pub fn build_packet(
    key: &[u8; 32],
    duration: u16,
    access_ip: Option<Ipv4Addr>,
) -> Result<[u8; PACKET_LEN]> {
    let mut packet = [0u8; PACKET_LEN];
    packet[0..4].copy_from_slice(&SPA_MAGIC);
    packet[4] = SPA_VERSION;
    packet[5] = MSG_KNOCK;
    packet[OFF_TIMESTAMP..OFF_TIMESTAMP + 8].copy_from_slice(&epoch_secs().to_be_bytes());

    let mut nonce = [0u8; 16];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut nonce);
    packet[OFF_NONCE..OFF_NONCE + 16].copy_from_slice(&nonce);

    let access = access_ip
        .map(|ip| u32::from_be_bytes(ip.octets()))
        .unwrap_or(0);
    packet[OFF_ACCESS_IP..OFF_ACCESS_IP + 4].copy_from_slice(&access.to_be_bytes());
    packet[OFF_DURATION..OFF_DURATION + 2].copy_from_slice(&duration.to_be_bytes());

    let l1_key = u64::from_le_bytes(key[..8].try_into().unwrap());
    let tag = spa_common::l1_tag(l1_key, &packet);
    packet[L1_TAG_OFFSET..L1_TAG_OFFSET + 8].copy_from_slice(&tag.to_le_bytes());

    let mut mac = HmacSha256::new_from_slice(key).context("invalid HMAC key length")?;
    mac.update(&packet[..HMAC_OFFSET]);
    let tag = mac.finalize().into_bytes();
    packet[HMAC_OFFSET..HMAC_OFFSET + HMAC_LEN].copy_from_slice(&tag);
    Ok(packet)
}

/// Read a 64-hex-character key file into a 32-byte key.
pub fn load_key(path: &Path) -> Result<[u8; 32]> {
    let contents =
        fs::read_to_string(path).with_context(|| format!("reading key file {}", path.display()))?;
    let hex = contents.trim();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("{} must contain exactly 64 hex characters", path.display());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if fs::metadata(path)?.mode() & 0o077 != 0 {
            warn!(
                "{} is readable by group/other, chmod 600 it",
                path.display()
            );
        }
    }

    let mut key = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        key[i] = u8::from_str_radix(std::str::from_utf8(chunk)?, 16)?;
    }
    Ok(key)
}

/// Generate a fresh random 32-byte HMAC key.
pub fn generate_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    rand::rng().fill_bytes(&mut key);
    key
}

/// Current Unix time in seconds.
pub fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before the unix epoch")
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_key() -> [u8; 32] {
        [0x42; 32]
    }

    #[test]
    fn packet_has_expected_size_and_header() {
        let packet = build_packet(&fixed_key(), 30, None).unwrap();
        assert_eq!(packet.len(), PACKET_LEN);
        assert_eq!(&packet[0..4], &SPA_MAGIC);
        assert_eq!(packet[4], SPA_VERSION);
        assert_eq!(packet[5], MSG_KNOCK);
        assert_eq!(&packet[36..40], &[0, 0, 0, 0]);
        assert_eq!(
            u16::from_be_bytes(packet[OFF_DURATION..OFF_DURATION + 2].try_into().unwrap()),
            30
        );
    }

    #[test]
    fn hmac_covers_body() {
        let key = fixed_key();
        let packet = build_packet(&key, 30, None).unwrap();
        let mut mac = HmacSha256::new_from_slice(&key).unwrap();
        mac.update(&packet[..HMAC_OFFSET]);
        assert!(mac
            .verify_slice(&packet[HMAC_OFFSET..HMAC_OFFSET + HMAC_LEN])
            .is_ok());
    }

    #[test]
    fn l1_tag_matches_body() {
        let key = fixed_key();
        let packet = build_packet(&key, 30, None).unwrap();
        let l1_key = u64::from_le_bytes(key[..8].try_into().unwrap());
        assert_eq!(
            spa_common::read_u64_le(&packet, L1_TAG_OFFSET),
            spa_common::l1_tag(l1_key, &packet)
        );
    }

    #[test]
    fn access_ip_is_encoded_big_endian() {
        let ip = Ipv4Addr::new(192, 0, 2, 10);
        let packet = build_packet(&fixed_key(), 30, Some(ip)).unwrap();
        assert_eq!(
            &packet[OFF_ACCESS_IP..OFF_ACCESS_IP + 4],
            &ip.octets()
        );
    }
}
