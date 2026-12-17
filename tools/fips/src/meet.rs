//! `meet/1`: find public meeting nodes in Nostr adverts and keep two links.
//!
//! The rule is shared with the iOS FIPS Node and the Android sample
//! (fips-signer-kit `vectors/meet.json`), so two phones that read the same
//! adverts rank them in the same order and link to the same node:
//!
//! 1. Read `{"kinds":[37195],"#d":["fips-overlay-v1"]}` from [`RELAYS`],
//!    read only, [`FETCH_TIMEOUT`] per relay. The client holds no key, so it
//!    cannot sign, publish or answer AUTH.
//! 2. Drop events whose id or signature does not check, then keep each
//!    author's newest advert (tie: lowest id); only that one counts.
//!    Keep it only if it passes [`check`] (kind, `d`, not our own key, a
//!    future `expiration`, protocol `fips-overlay-v1`, the content, and a
//!    `udp` endpoint on a public IPv4 literal, see [`public_udp`]).
//! 3. Rank by `sha256("fips-meet/1" || pubkey)`, lowest first.
//! 4. Dial in rank order until [`WANT_LINKS`] links are up, at most
//!    [`MAX_TRIES`] candidates per run, [`DIAL_WAIT`] each; a candidate that
//!    fails is skipped for [`SKIP_FOR`].
//! 5. Re-run the read on start and when every link is lost. Links that are up
//!    are kept; a lost one is replaced from the current ranking.
//!
//! The node's own Nostr stays off: it publishes no advert and answers no
//! traversal offer. Links are made through the node's control socket, which
//! lives in the app's private data directory.

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use fips::nostr::{ADVERT_IDENTIFIER, ADVERT_KIND};
use nostr_sdk::{Client, Event, Filter, Kind, PublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Relays the adverts are read from (Tod, 12-17: Ted's four).
pub const RELAYS: &[&str] = &["wss://relay.damus.io", "wss://nos.lol", "wss://temp.iris.to", "wss://relay.btcforplebs.com"];
pub const SALT: &[u8] = b"fips-meet/1";
pub const WANT_LINKS: usize = 2;
pub const MAX_TRIES: usize = 6;
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
pub const DIAL_WAIT: Duration = Duration::from_secs(5);
pub const SKIP_FOR: Duration = Duration::from_secs(600);
/// A candidate set read earlier is used for this long when no relay answers.
pub const CACHE_MAX_AGE: Duration = Duration::from_secs(24 * 3600);
/// While nothing links, a read is repeated no sooner than this, doubling up
/// to [`READ_BACKOFF_MAX`]. One read is about 1 MB of adverts.
pub const READ_BACKOFF_MIN: Duration = Duration::from_secs(600);
pub const READ_BACKOFF_MAX: Duration = Duration::from_secs(3600);
/// Reads are never closer than this, even when links keep coming up and
/// dropping (a node that accepts a link and drops it again must not make the
/// phone download the advert set every few ticks).
pub const READ_MIN_GAP: Duration = Duration::from_secs(60);
/// After a read no relay answered (costs next to nothing): try again after.
pub const READ_RETRY_FAILED: Duration = Duration::from_secs(60);
/// How often the links are checked.
const CHECK_EVERY: Duration = Duration::from_secs(5);
/// Bound on what one relay may hand us; the advert set is a few hundred.
const MAX_EVENTS_PER_RELAY: usize = 5000;
const MAX_CONTENT_BYTES: usize = 8 * 1024;

/// An advert as meet/1 reads it: the event's fields, after the Nostr
/// library checked its id and signature (step 0).
#[derive(Clone, Debug, Deserialize)]
pub struct Advert {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u64,
    pub tags: Vec<Vec<String>>,
    pub content: String,
}

impl Advert {
    /// Only for an event whose id and signature check.
    pub fn from_verified(event: &Event) -> Self {
        Self {
            id: event.id.to_hex(),
            pubkey: event.pubkey.to_hex(),
            created_at: event.created_at.as_secs(),
            kind: u64::from(event.kind.as_u16()),
            tags: event.tags.iter().map(|t| t.as_slice().to_vec()).collect(),
            content: event.content.clone(),
        }
    }

    fn tag(&self, name: &str) -> Option<&str> {
        self.tags.iter().find(|t| t.len() >= 2 && t[0] == name).map(|t| t[1].as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub npub: String,
    pub pubkey: [u8; 32],
    pub addr: SocketAddrV4,
}

/// The outcome of steps 2-4.
#[derive(Clone, Debug, Default)]
pub struct Ranked {
    pub order: Vec<Candidate>,
    /// Dropped authors (npub) and the first check they failed.
    pub rejected: BTreeMap<String, &'static str>,
}

/// The rank score: lower dials first.
pub fn score(pubkey: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SALT);
    h.update(pubkey);
    h.finalize().into()
}

/// Ranges that are never a meeting node (MEET.md step 3).
const BLOCKED: &[([u8; 4], u32)] = &[
    ([0, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12),
    ([192, 0, 2, 0], 24),
    ([192, 168, 0, 0], 16),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([224, 0, 0, 0], 4),
    ([240, 0, 0, 0], 4),
];

fn decimal(text: &str, max_len: usize) -> Option<u32> {
    let ok = (1..=max_len).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit()) && !(text.len() > 1 && text.starts_with('0'));
    ok.then(|| text.parse().ok()).flatten()
}

/// `a.b.c.d:port` with a public IPv4 and port 1-65535, written exactly so.
pub fn public_udp(addr: &str) -> Option<SocketAddrV4> {
    let (host, port) = addr.rsplit_once(':')?;
    let port = decimal(port, 5).filter(|p| (1..=65535).contains(p))?;
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (o, p) in octets.iter_mut().zip(&parts) {
        *o = u8::try_from(decimal(p, 3)?).ok()?;
    }
    let ip = u32::from_be_bytes(octets);
    if BLOCKED.iter().any(|(first, len)| ip & (u32::MAX << (32 - len)) == u32::from_be_bytes(*first)) {
        return None;
    }
    Some(SocketAddrV4::new(Ipv4Addr::from(octets), port as u16))
}

/// Step 3: why the advert is out, or its dial address.
pub fn check(ev: &Advert, now: u64, own: Option<&str>) -> Result<SocketAddrV4, &'static str> {
    if ev.kind != u64::from(ADVERT_KIND) {
        return Err("kind");
    }
    if ev.tag("d") != Some(ADVERT_IDENTIFIER) {
        return Err("d");
    }
    if own.is_some_and(|o| o.eq_ignore_ascii_case(&ev.pubkey)) {
        return Err("self");
    }
    match ev.tag("expiration").and_then(|e| e.bytes().all(|b| b.is_ascii_digit()).then(|| e.parse::<u64>().ok()).flatten()) {
        Some(exp) if exp > now => {}
        _ => return Err("expiration"),
    }
    if ev.tag("protocol") != Some(ADVERT_IDENTIFIER) {
        return Err("protocol");
    }
    if ev.content.len() > MAX_CONTENT_BYTES {
        return Err("content");
    }
    let body: serde_json::Value = serde_json::from_str(&ev.content).map_err(|_| "content")?;
    let version_is_1 = body["version"].as_f64() == Some(1.0);
    if !body.is_object() || body["identifier"] != ADVERT_IDENTIFIER || !version_is_1 {
        return Err("content");
    }
    let endpoints = body["endpoints"].as_array().ok_or("content")?;
    endpoints
        .iter()
        .find_map(|ep| (ep["transport"] == "udp").then(|| ep["addr"].as_str().and_then(public_udp)).flatten())
        .ok_or("no_public_udp")
}

fn pubkey_bytes(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

pub fn npub(pubkey: &[u8; 32]) -> String {
    bech32::encode::<bech32::Bech32>(bech32::Hrp::parse_unchecked("npub"), pubkey).unwrap_or_default()
}

/// Steps 2-4. `own` is this node's pubkey in hex.
pub fn rank(adverts: &[Advert], now: u64, own: Option<&str>) -> Ranked {
    let mut newest: HashMap<String, &Advert> = HashMap::new();
    for ev in adverts {
        let key = ev.pubkey.to_ascii_lowercase();
        let replace = match newest.get(&key) {
            None => true,
            Some(cur) => (ev.created_at, std::cmp::Reverse(ev.id.to_ascii_lowercase())) > (cur.created_at, std::cmp::Reverse(cur.id.to_ascii_lowercase())),
        };
        if replace {
            newest.insert(key, ev);
        }
    }
    let mut out = Ranked::default();
    for (key, ev) in newest {
        let Some(pk) = pubkey_bytes(&key) else { continue };
        match check(ev, now, own) {
            Ok(addr) => out.order.push(Candidate { npub: npub(&pk), pubkey: pk, addr }),
            Err(why) => {
                out.rejected.insert(npub(&pk), why);
            }
        }
    }
    out.order.sort_by_cached_key(|c| score(&c.pubkey));
    out
}

/// Step 5: the order without skipped authors, at most [`MAX_TRIES`].
pub fn tries(order: &[Candidate], skipped: impl Fn(&str) -> bool) -> Vec<&Candidate> {
    order.iter().filter(|c| !skipped(&c.npub)).take(MAX_TRIES).collect()
}

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Step 1. Returns the events and how many relays answered.
pub async fn fetch(relays: &[&str]) -> (Vec<Advert>, usize) {
    let filter = Filter::new().kind(Kind::Custom(ADVERT_KIND)).identifier(ADVERT_IDENTIFIER);
    let mut set = tokio::task::JoinSet::new();
    for url in relays {
        let url = url.to_string();
        let filter = filter.clone();
        set.spawn(async move {
            // A client per relay with no signer: it can only read.
            let client = Client::default();
            if client.add_relay(&url).await.is_err() {
                return None;
            }
            let read = async {
                client.try_connect_relay(&url, FETCH_TIMEOUT).await.ok()?;
                client.fetch_events_from([url.as_str()], filter, FETCH_TIMEOUT).await.ok()
            };
            let got = tokio::time::timeout(FETCH_TIMEOUT * 2, read).await.ok().flatten();
            client.shutdown().await;
            // Step 0: drop events whose id or signature does not check.
            got.map(|events| {
                events.into_iter().take(MAX_EVENTS_PER_RELAY).filter(|e| e.verify().is_ok()).map(|e| Advert::from_verified(&e)).collect::<Vec<_>>()
            })
        });
    }
    let (mut events, mut answered) = (Vec::new(), 0);
    while let Some(res) = set.join_next().await {
        if let Ok(Some(got)) = res {
            answered += 1;
            events.extend(got);
        }
    }
    (events, answered)
}

/// One row of the JNI status link list.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct LinkView {
    pub npub: String,
    /// 1 = first in the shared order.
    pub rank: usize,
    pub up: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub srtt_ms: Option<f64>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct MeetStatus {
    /// `starting`, `searching`, `linked`, `no_meeting_node` or `off`.
    pub state: &'static str,
    pub candidates: usize,
    pub relays_answered: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_read_s_ago: Option<u64>,
    pub links: Vec<LinkView>,
}

pub type SharedStatus = Arc<Mutex<MeetStatus>>;

/// A peer as the node's control socket reports it.
#[derive(Clone, Debug, PartialEq)]
struct PeerRow {
    up: bool,
    srtt_ms: Option<f64>,
}

async fn control(path: &Path, request: serde_json::Value) -> Result<serde_json::Value> {
    let io = async {
        let mut stream = tokio::net::UnixStream::connect(path).await.context("control connect")?;
        let mut line = serde_json::to_vec(&request)?;
        line.push(b'\n');
        stream.write_all(&line).await?;
        let mut reply = String::new();
        BufReader::new(stream).take_line(&mut reply).await?;
        let reply: serde_json::Value = serde_json::from_str(reply.trim()).context("control reply")?;
        anyhow::ensure!(reply["status"] == "ok", "control: {}", reply["message"]);
        Ok(reply["data"].clone())
    };
    tokio::time::timeout(Duration::from_secs(6), io).await.context("control timeout")?
}

trait TakeLine {
    async fn take_line(&mut self, out: &mut String) -> std::io::Result<usize>;
}

impl<R: tokio::io::AsyncRead + Unpin> TakeLine for BufReader<R> {
    /// One reply line, bounded so a bad reply cannot grow without end.
    async fn take_line(&mut self, out: &mut String) -> std::io::Result<usize> {
        use tokio::io::AsyncReadExt;
        (&mut *self).take(1 << 20).read_line(out).await
    }
}

async fn peers(path: &Path) -> Result<HashMap<String, PeerRow>> {
    let data = control(path, serde_json::json!({ "command": "show_peers" })).await?;
    Ok(parse_peers(&data))
}

fn parse_peers(data: &serde_json::Value) -> HashMap<String, PeerRow> {
    let mut out = HashMap::new();
    for p in data["peers"].as_array().into_iter().flatten() {
        let Some(npub) = p["npub"].as_str() else { continue };
        let up = p["connectivity"].as_str().is_some_and(|c| c == "connected" || c == "stale");
        let srtt_ms = p["mmp"]["srtt_ms"].as_f64();
        out.insert(npub.to_string(), PeerRow { up, srtt_ms });
    }
    out
}

async fn connect(path: &Path, c: &Candidate) -> Result<()> {
    let req = serde_json::json!({
        "command": "connect",
        "params": { "npub": c.npub, "address": c.addr.to_string(), "transport": "udp" },
    });
    control(path, req).await.map(|_| ())
}

/// The run loop's memory between checks.
pub struct Meet {
    ctl: PathBuf,
    own: Option<String>,
    relays: Vec<&'static str>,
    ranked: Vec<Candidate>,
    read_at: Option<Instant>,
    relays_answered: usize,
    skip: HashMap<String, Instant>,
    status: SharedStatus,
    reads: ReadGate,
}

/// When `meet/1` reads the relays again (MEET.md step 5): on start, on the
/// first loss of every link (no sooner than [`READ_MIN_GAP`] after the last
/// read), and otherwise, while nothing links, only after
/// a backoff that starts at [`READ_BACKOFF_MIN`] and doubles to
/// [`READ_BACKOFF_MAX`]. Between reads the walk re-dials from the ranking it
/// already has.
#[derive(Debug)]
pub struct ReadGate {
    last: Option<(Instant, bool)>,
    had_links: bool,
    backoff: Duration,
}

impl Default for ReadGate {
    fn default() -> Self {
        Self { last: None, had_links: false, backoff: READ_BACKOFF_MIN }
    }
}

impl ReadGate {
    pub fn due(&self, up: usize, now: Instant) -> bool {
        if up > 0 {
            return false;
        }
        match self.last {
            None => true,
            Some((at, _)) if self.had_links => now.duration_since(at) >= READ_MIN_GAP,
            Some((at, false)) => now.duration_since(at) >= READ_RETRY_FAILED,
            Some((at, true)) => now.duration_since(at) >= self.backoff,
        }
    }

    /// A read happened at `now`; `answered` is whether any relay answered.
    pub fn read(&mut self, now: Instant, answered: bool) {
        if answered && self.last.is_some_and(|(_, ok)| ok) && !self.had_links {
            self.backoff = (self.backoff * 2).min(READ_BACKOFF_MAX);
        }
        self.had_links = false;
        self.last = Some((now, answered));
    }

    pub fn links(&mut self, up: usize) {
        if up > 0 {
            self.had_links = true;
            self.backoff = READ_BACKOFF_MIN;
        }
    }
}

impl Meet {
    pub fn new(ctl: PathBuf, own_npub: &str, status: SharedStatus) -> Self {
        let own = PublicKey::parse(own_npub).ok().map(|k| k.to_hex());
        Self { ctl, own, relays: RELAYS.to_vec(), ranked: Vec::new(), read_at: None, relays_answered: 0, skip: HashMap::new(), status, reads: ReadGate::default() }
    }

    /// Run until `stop` fires.
    pub async fn run(mut self, mut stop: tokio::sync::oneshot::Receiver<()>) {
        self.publish("starting", &HashMap::new());
        // `stop` is watched during the check too, so turning the bunker off
        // never waits on a read or a dial walk.
        loop {
            tokio::select! {
                _ = &mut stop => break,
                _ = self.check() => {}
            }
            tokio::select! {
                _ = &mut stop => break,
                _ = tokio::time::sleep(CHECK_EVERY) => {}
            }
        }
        self.publish("off", &HashMap::new());
    }

    async fn check(&mut self) {
        let mut seen = match peers(&self.ctl).await {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!("meet: {e:#}");
                return;
            }
        };
        let up = self.up_count(&seen);
        self.reads.links(up);
        if self.reads.due(up, Instant::now()) {
            self.read().await;
        }
        if up < WANT_LINKS {
            self.dial(&mut seen, up).await;
        }
        let state = match (self.up_count(&seen), self.ranked.is_empty()) {
            (0, true) => "no_meeting_node",
            (0, false) => "searching",
            _ => "linked",
        };
        self.publish(state, &seen);
    }

    fn up_count(&self, seen: &HashMap<String, PeerRow>) -> usize {
        self.ranked.iter().filter(|c| seen.get(&c.npub).is_some_and(|p| p.up)).count()
    }

    /// Step 1-3, falling back to the last set read within [`CACHE_MAX_AGE`].
    async fn read(&mut self) {
        let (events, answered) = fetch(&self.relays).await;
        self.reads.read(Instant::now(), answered > 0);
        self.relays_answered = answered;
        if answered > 0 {
            let ranked = rank(&events, unix_now(), self.own.as_deref());
            tracing::info!(relays = answered, adverts = events.len(), candidates = ranked.order.len(), rejected = ranked.rejected.len(), "meet/1 read");
            self.ranked = ranked.order;
            self.read_at = Some(Instant::now());
        } else if self.read_at.is_some_and(|t| t.elapsed() > CACHE_MAX_AGE) {
            tracing::warn!("meet/1: no relay answered and the last read is over 24 h old");
            self.ranked.clear();
            self.read_at = None;
        } else {
            tracing::warn!(cached = self.ranked.len(), "meet/1: no relay answered; ranking the last read");
        }
    }

    /// Step 4.
    async fn dial(&mut self, seen: &mut HashMap<String, PeerRow>, mut up: usize) {
        self.skip.retain(|_, at| at.elapsed() < SKIP_FOR);
        let picks: Vec<Candidate> =
            tries(&self.ranked, |n| self.skip.contains_key(n) || seen.get(n).is_some_and(|p| p.up)).into_iter().cloned().collect();
        for c in picks {
            if up >= WANT_LINKS {
                break;
            }
            if let Err(e) = connect(&self.ctl, &c).await {
                tracing::info!(npub = %c.npub, "meet/1 dial refused: {e:#}");
                self.skip.insert(c.npub.clone(), Instant::now());
                continue;
            }
            let deadline = Instant::now() + DIAL_WAIT;
            let linked = loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                if let Ok(now) = peers(&self.ctl).await {
                    *seen = now;
                }
                if seen.get(&c.npub).is_some_and(|p| p.up) {
                    break true;
                }
                if Instant::now() >= deadline {
                    break false;
                }
            };
            if linked {
                tracing::info!(npub = %c.npub, addr = %c.addr, "meet/1 link up");
                up += 1;
            } else {
                tracing::info!(npub = %c.npub, addr = %c.addr, "meet/1 no link in 5 s; skipped for 10 min");
                self.skip.insert(c.npub.clone(), Instant::now());
            }
        }
    }

    fn publish(&self, state: &'static str, seen: &HashMap<String, PeerRow>) {
        let links = link_views(&self.ranked, seen);
        let mut s = self.status.lock().unwrap_or_else(|p| p.into_inner());
        *s = MeetStatus {
            state,
            candidates: self.ranked.len(),
            relays_answered: self.relays_answered,
            last_read_s_ago: self.read_at.map(|t| t.elapsed().as_secs()),
            links,
        };
    }
}

/// The meeting-node rows: every ranked candidate the node holds a peer for.
fn link_views(ranked: &[Candidate], seen: &HashMap<String, PeerRow>) -> Vec<LinkView> {
    ranked
        .iter()
        .enumerate()
        .filter_map(|(i, c)| {
            seen.get(&c.npub).map(|p| LinkView { npub: c.npub.clone(), rank: i + 1, up: p.up, srtt_ms: p.srtt_ms })
        })
        .collect()
}

/// Where the control socket goes: the app's private `no_backup` directory
/// on Android, a per-process temp directory elsewhere (tests).
pub fn control_socket_path() -> Option<PathBuf> {
    #[cfg(target_os = "android")]
    {
        let cmdline = std::fs::read("/proc/self/cmdline").ok()?;
        let name = cmdline.split(|b| *b == 0).next()?;
        let name = std::str::from_utf8(name).ok()?;
        let pkg = name.split(':').next()?;
        if pkg.is_empty() || !pkg.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_') {
            return None;
        }
        // SAFETY: getuid has no preconditions.
        let user = unsafe { libc_getuid() } / 100_000;
        let base = PathBuf::from(format!("/data/user/{user}/{pkg}"));
        base.is_dir().then(|| base.join("no_backup").join("fips").join("ctl.sock"))
    }
    #[cfg(not(target_os = "android"))]
    {
        Some(std::env::temp_dir().join(format!("amber-fips-{}", std::process::id())).join("ctl.sock"))
    }
}

#[cfg(target_os = "android")]
unsafe extern "C" {
    #[link_name = "getuid"]
    fn libc_getuid() -> u32;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// fips-signer-kit `vectors/meet.json` (main d1263a09), copied verbatim.
    const VECTORS: &str = include_str!("../tests/vectors/meet.json");

    #[derive(Deserialize)]
    struct Vectors {
        salt: String,
        picks: usize,
        max_tries: usize,
        sets: Vec<Set>,
    }

    #[derive(Deserialize)]
    struct Set {
        name: String,
        #[serde(rename = "self")]
        own: String,
        now: u64,
        skip: Vec<String>,
        adverts: Vec<Advert>,
        expect: Expect,
    }

    #[derive(Deserialize)]
    struct Expect {
        order: Vec<String>,
        scores: Vec<String>,
        tries: Vec<String>,
        picks: Vec<String>,
        rejected: BTreeMap<String, String>,
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn passes_the_shared_meet_vectors() {
        let v: Vectors = serde_json::from_str(VECTORS).unwrap();
        assert_eq!(v.salt.as_bytes(), SALT);
        assert_eq!((v.picks, v.max_tries), (WANT_LINKS, MAX_TRIES));
        assert!(v.sets.len() >= 8);
        for set in &v.sets {
            let own = PublicKey::parse(&set.own).unwrap().to_hex();
            let r = rank(&set.adverts, set.now, Some(&own));
            let order: Vec<String> = r.order.iter().map(|c| c.npub.clone()).collect();
            assert_eq!(order, set.expect.order, "{}: order", set.name);
            let scores: Vec<String> = r.order.iter().map(|c| hex(&score(&c.pubkey))).collect();
            assert_eq!(scores, set.expect.scores, "{}: scores", set.name);
            let t: Vec<String> = tries(&r.order, |n| set.skip.iter().any(|s| s == n)).iter().map(|c| c.npub.clone()).collect();
            assert_eq!(t, set.expect.tries, "{}: tries", set.name);
            assert_eq!(t.iter().take(WANT_LINKS).cloned().collect::<Vec<_>>(), set.expect.picks, "{}: picks", set.name);
            let rejected: BTreeMap<String, String> = r.rejected.iter().map(|(k, v)| (k.clone(), v.to_string())).collect();
            assert_eq!(rejected, set.expect.rejected, "{}: rejected", set.name);
        }
    }

    #[test]
    fn a_tampered_event_fails_step_zero() {
        use nostr_sdk::{EventBuilder, Keys, Tag, TagKind, Timestamp};
        let keys = Keys::generate();
        let ev = EventBuilder::new(Kind::Custom(ADVERT_KIND), "{}")
            .tags([Tag::identifier(ADVERT_IDENTIFIER), Tag::custom(TagKind::custom("protocol"), [ADVERT_IDENTIFIER])])
            .custom_created_at(Timestamp::from(1))
            .sign_with_keys(&keys)
            .unwrap();
        assert!(ev.verify().is_ok());
        let mut json = serde_json::to_value(&ev).unwrap();
        json["content"] = serde_json::json!(r#"{"identifier":"fips-overlay-v1"}"#);
        let forged: Event = serde_json::from_value(json).unwrap();
        assert!(forged.verify().is_err());
        let a = Advert::from_verified(&ev);
        assert_eq!((a.pubkey.as_str(), a.kind), (keys.public_key().to_hex().as_str(), u64::from(ADVERT_KIND)));
    }

    #[test]
    fn npub_matches_the_nostr_library() {
        let keys = nostr_sdk::Keys::generate();
        use nostr_sdk::ToBech32;
        assert_eq!(npub(&keys.public_key().to_bytes()), keys.public_key().to_bech32().unwrap());
    }

    #[test]
    fn reads_on_start_and_first_loss_then_backs_off() {
        let t0 = Instant::now();
        let mut g = ReadGate::default();
        assert!(g.due(0, t0), "start");
        g.read(t0, true);
        assert!(!g.due(0, t0 + CHECK_EVERY), "nothing links: no read every tick");
        assert!(!g.due(0, t0 + READ_BACKOFF_MIN - Duration::from_secs(1)));
        let t1 = t0 + READ_BACKOFF_MIN;
        assert!(g.due(0, t1));
        g.read(t1, true);
        assert!(!g.due(0, t1 + READ_BACKOFF_MIN), "backoff doubled");
        assert!(g.due(0, t1 + READ_BACKOFF_MIN * 2));
        let mut t = t1;
        for _ in 0..10 {
            t += READ_BACKOFF_MAX;
            assert!(g.due(0, t));
            g.read(t, true);
        }
        assert!(g.due(0, t + READ_BACKOFF_MAX), "capped at the max");
        // Links come up: never a read while up; the first loss reads at once.
        g.links(2);
        assert!(!g.due(2, t + READ_BACKOFF_MAX * 5));
        let lost = t + READ_MIN_GAP;
        assert!(g.due(0, lost), "first loss of every link");
        g.read(lost, true);
        assert!(!g.due(0, lost + CHECK_EVERY));
        assert!(g.due(0, lost + READ_BACKOFF_MIN), "backoff reset by the links");
        // Ten minutes of 5 s ticks with nothing linking: at most 2 reads.
        let mut g = ReadGate::default();
        let mut reads = 0;
        for i in 0..120u32 {
            let now = t0 + CHECK_EVERY * i;
            if g.due(0, now) {
                g.read(now, true);
                reads += 1;
            }
        }
        assert!(reads <= 2, "{reads}");
    }

    #[test]
    fn a_flapping_link_reads_at_most_once_a_minute() {
        let t0 = Instant::now();
        let mut g = ReadGate::default();
        g.read(t0, true);
        let mut reads = 0;
        // Ten minutes: up on one tick, gone on the next.
        for i in 1..=120u32 {
            let now = t0 + CHECK_EVERY * i;
            let up = if i % 2 == 0 { 1 } else { 0 };
            g.links(up);
            if g.due(up, now) {
                g.read(now, true);
                reads += 1;
            }
        }
        assert!((1..=10).contains(&reads), "{reads}");
        // A first loss soon after a read waits for the gap, then reads.
        let mut g = ReadGate::default();
        g.read(t0, true);
        g.links(2);
        assert!(!g.due(0, t0 + Duration::from_secs(10)));
        assert!(g.due(0, t0 + READ_MIN_GAP));
    }

    #[test]
    fn a_read_no_relay_answered_is_retried_after_a_minute() {
        let t0 = Instant::now();
        let mut g = ReadGate::default();
        g.read(t0, false);
        assert!(!g.due(0, t0 + CHECK_EVERY));
        assert!(g.due(0, t0 + READ_RETRY_FAILED));
    }

    #[tokio::test]
    async fn stop_does_not_wait_for_a_check() {
        let dir = std::env::temp_dir().join(format!("amber-meet-stop-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("ctl.sock");
        // A control socket that accepts and never answers: every check hangs
        // until its 6 s timeout.
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let hold = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = listener.accept().await {
                held.push(s);
            }
        });
        let (tx, rx) = tokio::sync::oneshot::channel();
        let meet = Meet::new(sock.clone(), "", SharedStatus::default());
        let run = tokio::spawn(meet.run(rx));
        tokio::time::sleep(Duration::from_millis(300)).await;
        let t = Instant::now();
        tx.send(()).unwrap();
        run.await.unwrap();
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
        hold.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_rows_come_from_ranked_peers_only() {
        let c = |n: u8| Candidate { npub: npub(&[n; 32]), pubkey: [n; 32], addr: "8.8.8.8:1".parse().unwrap() };
        let ranked = vec![c(1), c(2)];
        let data = serde_json::json!({"peers": [
            {"npub": ranked[1].npub, "connectivity": "connected", "mmp": {"srtt_ms": 87.5}},
            {"npub": "npub1someoneelse", "connectivity": "connected"},
        ]});
        let rows = link_views(&ranked, &parse_peers(&data));
        assert_eq!(rows, vec![LinkView { npub: ranked[1].npub.clone(), rank: 2, up: true, srtt_ms: Some(87.5) }]);
    }
}
