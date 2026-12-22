use anyhow::{Context as _, Result, bail};
use aya::{
    Ebpf,
    maps::{Array, HashMap as BpfHashMap, MapData, RingBuf},
    programs::{Xdp, XdpMode},
};
use clap::{Parser, Subcommand, ValueEnum};
use hmac::{Hmac, Mac};
use log::{debug, info, warn};
use rand::RngCore as _; // `fill_bytes` on ThreadRng
use sha2::Sha256;
use spa_common::{
    CFG_ENFORCE, CFG_L1_KEY_HIGH, CFG_L1_KEY_LOW, CFG_PROTECTED_PORT, CFG_SPA_PORT, HMAC_LEN,
    HMAC_OFFSET, L1_TAG_OFFSET, MSG_KNOCK, OFF_ACCESS_IP, OFF_DURATION, OFF_NONCE, OFF_TIMESTAMP,
    PACKET_LEN, SPA_MAGIC, SPA_VERSION, SpaEvent,
};
use std::{
    collections::HashMap as StdHashMap,
    fs,
    mem::size_of,
    net::{Ipv4Addr, UdpSocket},
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::unix::AsyncFd,
    signal,
    time::{MissedTickBehavior, interval},
};

type HmacSha256 = Hmac<Sha256>;
type AllowedMap = BpfHashMap<MapData, u32, u64>;
type ConfigMap = Array<MapData, u32>;
type EventsRing = RingBuf<MapData>;

#[derive(Debug, Parser)]
#[command(name = "spa", about = "eBPF/XDP Single Packet Authorization")]
struct Opt {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the SPA daemon (loads the XDP program into the host kernel)
    Serve(ServeOpt),
    /// Send a single authorization packet (knock)
    Knock(KnockOpt),
    /// Print a fresh random 32-byte HMAC key as 64 hex characters
    Keygen,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum XdpModeOpt {
    Default,
    Skb,
    Driver,
    Hardware,
}

impl From<XdpModeOpt> for XdpMode {
    fn from(value: XdpModeOpt) -> Self {
        match value {
            XdpModeOpt::Default => XdpMode::Default,
            XdpModeOpt::Skb => XdpMode::Skb,
            XdpModeOpt::Driver => XdpMode::Driver,
            XdpModeOpt::Hardware => XdpMode::Hardware,
        }
    }
}

#[derive(Debug, Parser)]
struct ServeOpt {
    /// Host interface the XDP program is attached to
    #[arg(short, long, default_value = "eth0")]
    iface: String,

    /// UDP port that carries SPA packets
    #[arg(long, default_value_t = 55555)]
    spa_port: u16,

    /// TCP port hidden until a valid SPA packet is received
    #[arg(long, default_value_t = 22)]
    protected_port: u16,

    /// File with 64 hex characters (32-byte HMAC key)
    #[arg(long, default_value = "/etc/spa/spa.key")]
    key_file: PathBuf,

    /// Actually drop unauthorized traffic. Without this the daemon only observes.
    #[arg(long)]
    enforce: bool,

    /// Operator IP with a permanent grant (anti-lockout, repeatable)
    #[arg(long)]
    safety_ip: Vec<Ipv4Addr>,

    /// Maximum grant lifetime in seconds
    #[arg(long, default_value_t = 30)]
    grant_ttl: u64,

    /// Allowed clock skew in seconds
    #[arg(long, default_value_t = 30)]
    max_skew: u64,

    /// Maximum number of remembered nonces (fail closed when full)
    #[arg(long, default_value_t = 4096)]
    replay_capacity: usize,

    /// XDP attach mode
    #[arg(long, value_enum, default_value = "default")]
    xdp_mode: XdpModeOpt,
}

#[derive(Debug, Parser)]
struct KnockOpt {
    /// Address of the protected host
    #[arg(short, long)]
    server: Ipv4Addr,

    #[arg(long, default_value_t = 55555)]
    spa_port: u16,

    #[arg(long, default_value = "/etc/spa/spa.key")]
    key_file: PathBuf,

    /// Requested grant lifetime in seconds (clamped by the daemon)
    #[arg(long, default_value_t = 30)]
    duration: u16,

    /// IP to authorize; must match the UDP source. Omit to authorize the source.
    #[arg(long)]
    access_ip: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, Copy)]
struct ServeConfig {
    grant_ttl: u64,
    max_skew: u64,
}

struct Replay {
    seen: StdHashMap<[u8; 16], u64>,
    capacity: usize,
}

impl Replay {
    fn new(capacity: usize) -> Self {
        Self {
            seen: StdHashMap::new(),
            capacity,
        }
    }

    fn accept(&mut self, nonce: [u8; 16], now: u64) -> bool {
        if self.seen.len() >= self.capacity {
            // Fail closed rather than evicting entries an attacker could replay.
            warn!("replay cache full, rejecting SPA packets");
            return false;
        }
        self.seen.insert(nonce, now).is_none()
    }

    fn prune(&mut self, now: u64, max_skew: u64) {
        let window = max_skew.saturating_mul(2).saturating_add(1);
        self.seen
            .retain(|_, seen_at| now.abs_diff(*seen_at) <= window);
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    match Opt::parse().command {
        Command::Serve(opt) => serve(opt).await,
        Command::Knock(opt) => knock(opt),
        Command::Keygen => {
            let mut key = [0u8; 32];
            let mut rng = rand::rng();
            rng.fill_bytes(&mut key);
            for byte in key {
                print!("{byte:02x}");
            }
            println!();
            Ok(())
        }
    }
}

async fn serve(opt: ServeOpt) -> Result<()> {
    bump_memlock();
    let key = load_key(&opt.key_file)?;

    // The eBPF object is compiled by build.rs and embedded in this binary.
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/spa-ebpf"
    )))?;

    let mut config: ConfigMap = Array::try_from(
        ebpf.take_map("SPA_CONFIG")
            .context("SPA_CONFIG map not found")?,
    )?;
    config.set(CFG_SPA_PORT, opt.spa_port as u32, 0)?;
    config.set(CFG_PROTECTED_PORT, opt.protected_port as u32, 0)?;
    config.set(CFG_ENFORCE, 0u32, 0)?;
    config.set(
        CFG_L1_KEY_LOW,
        u32::from_le_bytes(key[..4].try_into().unwrap()),
        0,
    )?;
    config.set(
        CFG_L1_KEY_HIGH,
        u32::from_le_bytes(key[4..8].try_into().unwrap()),
        0,
    )?;

    let mut allowed: AllowedMap = BpfHashMap::try_from(
        ebpf.take_map("SPA_ALLOWED")
            .context("SPA_ALLOWED map not found")?,
    )?;
    let ring: EventsRing = RingBuf::try_from(
        ebpf.take_map("SPA_EVENTS")
            .context("SPA_EVENTS map not found")?,
    )?;

    let link_id = {
        let program: &mut Xdp = ebpf
            .program_mut("spa_xdp")
            .context("spa_xdp program not found")?
            .try_into()?;
        program.load()?;
        program.attach(&opt.iface, opt.xdp_mode.into())?
    };
    info!(
        "XDP attached to {} (mode {:?}), SPA udp/{}, protected tcp/{}",
        opt.iface, opt.xdp_mode, opt.spa_port, opt.protected_port
    );

    // Install permanent safety grants before enabling enforcement.
    for ip in &opt.safety_ip {
        let canonical = u32::from_be_bytes(ip.octets());
        allowed.insert(&canonical, &u64::MAX, 0)?;
        info!("permanent safety grant for {ip}");
    }
    if opt.enforce {
        config.set(CFG_ENFORCE, 1u32, 0)?;
        warn!(
            "enforcement ON: new connections to tcp/{} are dropped without a valid SPA packet",
            opt.protected_port
        );
    } else {
        info!("observe mode: pass --enforce to actually drop unauthorized traffic");
    }

    let cfg = ServeConfig {
        grant_ttl: opt.grant_ttl,
        max_skew: opt.max_skew,
    };
    let mut replay = Replay::new(opt.replay_capacity);
    // SAFETY: `ring` owns its map fd, which stays open and unchanged for as long
    // as the AsyncFd owns it; we only poll it, never replace the fd.
    let mut poll = unsafe { AsyncFd::register_with_interest(ring, tokio::io::Interest::READABLE) }
        .map_err(std::io::Error::from)?;
    let mut ticker = interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            ready = poll.readable_mut() => {
                let mut guard = ready?;
                while let Some(item) = guard.get_inner_mut().next() {
                    match handle_event(&item, &key, &cfg, &mut allowed, &mut replay) {
                        Ok(true) => info!("SPA grant issued"),
                        Ok(false) => {}
                        Err(err) => warn!("SPA event handling failed: {err:#}"),
                    }
                }
                guard.clear_ready();
            }
            _ = ticker.tick() => {
                if let Err(err) = cleanup(&mut allowed) {
                    warn!("grant cleanup failed: {err:#}");
                }
                replay.prune(epoch_secs(), cfg.max_skew);
            }
            _ = signal::ctrl_c() => break,
        }
    }

    // Fail open first, then drop `ebpf` which detaches the XDP link.
    info!("shutting down, disabling enforcement");
    config.set(CFG_ENFORCE, 0u32, 0)?;
    drop(link_id);
    Ok(())
}

fn handle_event(
    data: &[u8],
    key: &[u8; 32],
    cfg: &ServeConfig,
    allowed: &mut AllowedMap,
    replay: &mut Replay,
) -> Result<bool> {
    if data.len() != size_of::<SpaEvent>() {
        debug!("ignoring ringbuf item of unexpected size {}", data.len());
        return Ok(false);
    }
    // Ringbuf entries are 8-byte aligned; read_unaligned keeps this safe anyway.
    let event: SpaEvent = unsafe { core::ptr::read_unaligned(data.as_ptr().cast::<SpaEvent>()) };
    let packet = event.packet;

    if packet[0..4] != SPA_MAGIC || packet[4] != SPA_VERSION || packet[5] != MSG_KNOCK {
        debug!("reject: bad magic, version or message type");
        return Ok(false);
    }
    if packet[36..40] != [0, 0, 0, 0] {
        debug!("reject: reserved bytes are not zero");
        return Ok(false);
    }

    // L2 authentication: constant-time HMAC over the body plus the L1 tag.
    let mut mac = HmacSha256::new_from_slice(key).context("invalid HMAC key length")?;
    mac.update(&packet[..HMAC_OFFSET]);
    if mac
        .verify_slice(&packet[HMAC_OFFSET..HMAC_OFFSET + HMAC_LEN])
        .is_err()
    {
        debug!("reject: HMAC verification failed");
        return Ok(false);
    }

    // Re-check the L1 tag as defense in depth (the XDP program already did).
    let l1_key = u64::from_le_bytes(key[..8].try_into().unwrap());
    if spa_common::read_u64_le(&packet, L1_TAG_OFFSET) != spa_common::l1_tag(l1_key, &packet) {
        debug!("reject: L1 tag mismatch");
        return Ok(false);
    }

    let now = epoch_secs();
    let timestamp = u64::from_be_bytes(packet[OFF_TIMESTAMP..OFF_TIMESTAMP + 8].try_into()?);
    if now.abs_diff(timestamp) > cfg.max_skew {
        debug!("reject: timestamp outside the skew window");
        return Ok(false);
    }

    // The authenticated access_ip must match the observed UDP source (or be 0,
    // meaning "authorize the source"). Prevents granting access to third parties.
    let access_ip = u32::from_be_bytes(packet[OFF_ACCESS_IP..OFF_ACCESS_IP + 4].try_into()?);
    if access_ip != 0 && access_ip != event.src_ip {
        debug!("reject: access_ip does not match the UDP source");
        return Ok(false);
    }

    let requested = u16::from_be_bytes(packet[OFF_DURATION..OFF_DURATION + 2].try_into()?);
    let ttl = (requested as u64).min(cfg.grant_ttl);
    if ttl == 0 {
        debug!("reject: zero duration");
        return Ok(false);
    }

    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&packet[OFF_NONCE..OFF_NONCE + 16]);
    if !replay.accept(nonce, now) {
        debug!("reject: replayed nonce or full replay cache");
        return Ok(false);
    }

    let expiry = monotonic_ns().saturating_add(ttl.saturating_mul(1_000_000_000));
    allowed.insert(&event.src_ip, &expiry, 0)?;
    info!(
        "grant for {} for {}s",
        Ipv4Addr::from(event.src_ip.to_be_bytes()),
        ttl
    );
    Ok(true)
}

fn cleanup(allowed: &mut AllowedMap) -> Result<()> {
    let now = monotonic_ns();
    let keys: Vec<u32> = allowed.keys().filter_map(|entry| entry.ok()).collect();
    for key in keys {
        match allowed.get(&key, 0) {
            // u64::MAX is the operator's permanent safety grant.
            Ok(expiry) if expiry != u64::MAX && expiry <= now => {
                allowed.remove(&key)?;
            }
            Ok(_) => {}
            Err(_) => {
                // Entry disappeared between keys() and get(); ignore.
            }
        }
    }
    Ok(())
}

fn knock(opt: KnockOpt) -> Result<()> {
    let key = load_key(&opt.key_file)?;
    let packet = build_packet(&key, opt.duration, opt.access_ip)?;
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.send_to(&packet, (opt.server, opt.spa_port))?;
    info!("knock sent to {}:{}", opt.server, opt.spa_port);
    Ok(())
}

fn build_packet(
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

fn load_key(path: &PathBuf) -> Result<[u8; 32]> {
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

fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before the unix epoch")
        .as_secs()
}

/// Nanoseconds on CLOCK_MONOTONIC, the same clock `bpf_ktime_get_ns` uses.
fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let ret = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if ret != 0 {
        warn!("clock_gettime(CLOCK_MONOTONIC) failed");
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

fn bump_memlock() {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("could not raise RLIMIT_MEMLOCK (ret={ret})");
    }
}
