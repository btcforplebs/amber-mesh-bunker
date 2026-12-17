//! A FIPS node on its own thread and tokio runtime, with an app-owned TUN:
//! the node hands mesh IPv6 packets to the caller instead of a kernel TUN
//! device, so no VpnService is involved. Adapted from Nostr Vault's
//! fips-v2-android/src/node.rs (MIT, The HAVEN Contributors), without the
//! NV fork's embedded control line, which upstream fips-mesh 0.5.4 lacks.

use std::net::Ipv6Addr;
use std::time::Duration;

use anyhow::{Context, Result};
use fips::upper::tun::TunOutboundTx;
use fips::{Config, Identity, Node};

pub(crate) struct Spawned {
    pub npub: String,
    pub address: Ipv6Addr,
    pub mtu: usize,
    pub tun: (TunOutboundTx, std::sync::mpsc::Receiver<Vec<u8>>),
    pub stop: tokio::sync::oneshot::Sender<()>,
    pub thread: std::thread::JoinHandle<()>,
}

/// Start a node that runs as `identity`. The key never goes in `config`, and
/// the running npub is checked against `identity`'s before this returns.
pub(crate) fn spawn(identity: Identity, config: Config) -> Result<Spawned> {
    let expected = identity.npub();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let thread = std::thread::Builder::new().name("amber-fips-node".into()).spawn(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
            Ok(rt) => rt,
            Err(e) => {
                let _ = ready_tx.send(Err(anyhow::anyhow!("runtime: {e}")));
                return;
            }
        };
        rt.block_on(async move {
            let mut node = match Node::with_identity(identity, config) {
                Ok(n) => n,
                Err(e) => {
                    let _ = ready_tx.send(Err(anyhow::anyhow!("Node::with_identity: {e}")));
                    return;
                }
            };
            let tun = node.enable_app_owned_tun();
            let npub = node.npub();
            let address = node.identity().address().to_ipv6();
            let mtu = node.effective_ipv6_mtu() as usize;
            if let Err(e) = node.start().await {
                let _ = ready_tx.send(Err(anyhow::anyhow!("start: {e}")));
                return;
            }
            let _ = ready_tx.send(Ok((npub, address, mtu, tun)));
            if let Err(e) = node
                .run_rx_loop_with_shutdown(async {
                    let _ = stop_rx.await;
                })
                .await
            {
                tracing::warn!("fips rx loop ended: {e}");
            }
            if let Err(e) = node.stop().await {
                tracing::warn!("fips stop: {e}");
            }
        });
    })?;

    let (npub, address, mtu, tun) = ready_rx.recv_timeout(Duration::from_secs(30)).context("node did not report ready")??;
    if npub != expected {
        let _ = stop_tx.send(());
        let _ = thread.join();
        anyhow::bail!("node key changed: started as {npub}, expected {expected}");
    }
    Ok(Spawned { npub, address, mtu, tun, stop: stop_tx, thread })
}
