//! Amber's FIPS node: start, share the bunker door on mesh port 80, status,
//! stop. One node per process.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use anyhow::{Context, Result};
use fips::{Config, Identity, PeerIdentity, decode_nsec, encode_nsec};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::node;
use crate::vendor::stack;

/// The mesh port the door is shared on; a client dials `<npub>.fips:80`.
pub const MESH_PORT: u16 = 80;

pub const ERR_NOT_RUNNING: i32 = -2;
pub const ERR_ALREADY_SHARED: i32 = -3;
pub const ERR_START: i32 = -5;

/// Public FIPS seed nodes: the node dials out to them over UDP and is then
/// reachable by its npub through them. Same seeds as Nostr Vault.
pub const PUBLIC_SEEDS: &[(&str, &str)] = &[
    ("npub1927ye6w57stma7yntatltdphes2fugdn8ktqdmp72225crrvgwqq4p7rkd", "fips1.iris.to:51820"),
    ("npub1zv3qmj7xz7znehyqwzpc26fcjxtcf7tpxeevxx93ymgm6kw7gjpqp9npvh", "fips2.iris.to:51820"),
];

/// What Amber may set; everything else is fixed below.
#[derive(Deserialize, Default, Debug, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    /// Dial out to [`PUBLIC_SEEDS`] so clients find this node by npub.
    pub public_seeds: bool,
    /// Test only: bind UDP to this IP (127.0.0.1) so a client on the same
    /// device can dial the node directly. Empty: dial out only.
    pub udp_bind: String,
    /// With `udp_bind`: the UDP port.
    pub udp_port: u16,
}

struct Running {
    npub: String,
    started: Instant,
    shared: Option<u16>,
    ctl: Arc<stack::Control>,
    stack_thread: std::thread::JoinHandle<()>,
    stop: tokio::sync::oneshot::Sender<()>,
    node_thread: std::thread::JoinHandle<()>,
}

static STATE: Mutex<Option<Running>> = Mutex::new(None);

fn state() -> MutexGuard<'static, Option<Running>> {
    STATE.lock().unwrap_or_else(|p| p.into_inner())
}

/// The node's config. Nostr is off: no adverts, no relays, no rendezvous.
/// Without `udp_bind` the UDP transport is outbound only, so the node opens
/// no listening port and works behind any NAT that lets UDP out. Every
/// caller value is parsed or re-encoded before it reaches the text.
pub fn config_yaml(opts: &Options) -> Result<Zeroizing<String>> {
    let mut peers = String::new();
    if opts.public_seeds {
        for (npub, addr) in PUBLIC_SEEDS {
            peers.push_str(&seed_yaml(npub, addr)?);
        }
    }
    let peers = if peers.is_empty() { "peers: []\n".to_string() } else { format!("peers:\n{peers}") };
    let udp = if opts.udp_bind.trim().is_empty() {
        "    outbound_only: true\n".to_string()
    } else {
        let ip: std::net::IpAddr = opts.udp_bind.trim().parse().context("udp_bind must be an IP address")?;
        anyhow::ensure!(opts.udp_port != 0, "udp_bind needs udp_port");
        let ip = match ip {
            std::net::IpAddr::V4(v4) => v4.to_string(),
            std::net::IpAddr::V6(v6) => format!("[{v6}]"),
        };
        format!("    bind_addr: \"{ip}:{}\"\n", opts.udp_port)
    };
    Ok(Zeroizing::new(format!(
        r#"node:
  leaf_only: true
  control:
    enabled: false
  rendezvous:
    nostr:
      enabled: false
      advertise: false
dns:
  enabled: false
transports:
  udp:
{udp}    advertise_on_nostr: false
    public: false
{peers}"#
    )))
}

fn seed_yaml(npub: &str, addr: &str) -> Result<String> {
    let npub = PeerIdentity::from_npub(npub).with_context(|| format!("seed {npub:?}"))?.npub();
    let (host, port) = addr.rsplit_once(':').context("seed address needs host:port")?;
    anyhow::ensure!(!host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'), "seed host {host:?}");
    let port: u16 = port.parse().context("seed port")?;
    Ok(format!("  - npub: \"{npub}\"\n    addresses:\n      - transport: udp\n        addr: \"{host}:{port}\"\n    connect_policy: auto_connect\n"))
}

pub fn mesh_config(yaml: &str) -> Result<Config> {
    let config: Config = serde_yaml::from_str(yaml).context("mesh config")?;
    config.validate().context("mesh config")?;
    Ok(config)
}

pub fn generate_nsec() -> String {
    encode_nsec(&Identity::generate().keypair().secret_key())
}

/// No total cap: reaching one would turn sharing off. Each visitor is held
/// to 256 MiB per sharing session and 6 open connections.
fn serve_limits() -> stack::ServeLimits {
    stack::ServeLimits { total_bytes: 0, per_peer_bytes: 256 << 20, per_peer_open: 6 }
}

pub fn start(nsec: &str, opts: &Options) -> Result<()> {
    let mut state = state();
    if state.is_some() {
        return Ok(());
    }
    let identity = Identity::from_secret_key(decode_nsec(nsec).context("nsec")?);
    let config = mesh_config(&config_yaml(opts)?)?;
    let node::Spawned { npub, address, mtu, tun, stop, thread: node_thread } = node::spawn(identity, config)?;
    tracing::info!(%npub, %address, mtu, "amber fips node started");
    let ctl = stack::Control::new();
    ctl.set_limits(serve_limits());
    let stack_ctl = ctl.clone();
    let (to_mesh, from_mesh) = tun;
    let stack_thread = std::thread::Builder::new().name("amber-fips-stack".into()).spawn(move || {
        if let Err(e) = stack::run_with(address, mtu, to_mesh, from_mesh, &stack_ctl) {
            tracing::warn!("fips stack stopped: {e:#}");
        }
    });
    let stack_thread = match stack_thread {
        Ok(t) => t,
        Err(e) => {
            let _ = stop.send(());
            let _ = node_thread.join();
            return Err(e.into());
        }
    };
    *state = Some(Running { npub, started: Instant::now(), shared: None, ctl, stack_thread, stop, node_thread });
    Ok(())
}

/// Share the loopback `port` (the door) on mesh port 80.
pub fn share(port: u16) -> i32 {
    let mut state = state();
    let Some(run) = state.as_mut() else { return ERR_NOT_RUNNING };
    match run.shared {
        Some(p) if p == port && !run.ctl.cap_reached() => return 0,
        Some(p) if p != port => return ERR_ALREADY_SHARED,
        _ => {}
    }
    if !run.ctl.set_serve(Some(SocketAddr::from(([127, 0, 0, 1], port)))) {
        return ERR_START;
    }
    run.shared = Some(port);
    0
}

pub fn unshare() -> i32 {
    let mut state = state();
    let Some(run) = state.as_mut() else { return ERR_NOT_RUNNING };
    run.shared = None;
    if run.ctl.set_serve(None) { 0 } else { ERR_START }
}

pub fn stop() {
    let Some(run) = state().take() else { return };
    run.ctl.stop();
    let _ = run.stack_thread.join();
    let _ = run.stop.send(());
    let _ = run.node_thread.join();
    tracing::info!("amber fips node stopped");
}

#[derive(Serialize)]
struct Status {
    running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    npub: Option<String>,
    uptime_s: u64,
    exported: Vec<u16>,
    cap_reached: bool,
}

pub fn status_json() -> String {
    let state = state();
    let status = match state.as_ref() {
        None => Status { running: false, npub: None, uptime_s: 0, exported: Vec::new(), cap_reached: false },
        Some(run) => Status {
            running: true,
            npub: Some(run.npub.clone()),
            uptime_s: run.started.elapsed().as_secs(),
            exported: run.shared.filter(|_| !run.ctl.cap_reached()).into_iter().collect(),
            cap_reached: run.ctl.cap_reached(),
        },
    };
    serde_json::to_string(&status).unwrap_or_else(|_| "{\"running\":false}".into())
}
