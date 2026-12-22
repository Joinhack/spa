use anyhow::Result;
use clap::Parser;
use spa_client::{KnockOpt, knock};

/// SPA client — send a single authorization packet (knock) to a protected host.
#[derive(Debug, Parser)]
#[command(name = "spa-knock", about = "Send an SPA authorization packet (knock)")]
struct Opt {
    #[command(flatten)]
    knock: KnockOpt,
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    knock(&Opt::parse().knock)
}
