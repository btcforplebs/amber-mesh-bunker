//! JNI bridge for Amber's FIPS bunker (`com.greenart7c3.nostrsigner.fips.FipsNative`).
//!
//! The engine is Nostr Vault's `nvfips` (fips-v2-android), used unchanged: a
//! userspace FIPS node (no VpnService, no TUN device) whose mesh TCP is spliced
//! to one loopback port. This wrapper only narrows what Amber may ask of it:
//!
//! - Nostr is always off (`nostr_off`): no advert, no rendezvous, no relay.
//!   The node is found by its npub through the public FIPS seeds, or at a
//!   fixed UDP address.
//! - The node key is passed in by the app and is never an account key; the
//!   app checks that before calling `start`.
//! - Only `start`, `share`, `unshare`, `status`, `stop` and key generation are
//!   exposed. No ingress, no relay push.

use jni::JNIEnv;
use jni::objects::{JClass, JString};
use jni::sys::{jint, jstring};
use serde::Deserialize;

/// What Amber may set. Everything else in `nvfips::StartOptions` keeps its
/// default, and `nostr_off` is forced on.
#[derive(Deserialize, Default, Debug, PartialEq)]
#[serde(default, deny_unknown_fields)]
struct BunkerOptions {
    /// Peer with the public FIPS seeds, so clients find this node by npub.
    public_seeds: bool,
    /// IP the UDP transport binds; empty binds every interface.
    udp_bind: String,
    /// Local UDP port; 0 lets the OS choose.
    udp_port: u16,
}

/// The engine reads 0 as "its 1 GiB default", and reaching a total cap turns
/// sharing off: a stranger pulling 1 GiB would switch the bunker off. The
/// engine's per-visitor cap (256 MiB per sharing session) still applies.
const NO_SERVE_CAP: u64 = u64::MAX;

const ERR_CONFIG: jint = -1;
const ERR_START: jint = -5;

fn engine_options(raw: &str) -> Result<nvfips::StartOptions, jint> {
    let opts: BunkerOptions = serde_json::from_str(raw).map_err(|_| ERR_CONFIG)?;
    Ok(nvfips::StartOptions {
        nostr_off: true,
        public_seeds: opts.public_seeds,
        udp_bind: opts.udp_bind,
        udp_port: opts.udp_port,
        max_serve_bytes: NO_SERVE_CAP,
        ..Default::default()
    })
}

fn start(nsec: &str, raw_opts: &str) -> jint {
    let opts = match engine_options(raw_opts) {
        Ok(o) => o,
        Err(code) => return code,
    };
    nvfips::init_logging();
    match nvfips::start(nsec, &opts) {
        Ok(()) => 0,
        Err(e) => {
            tracing::warn!("amber fips start: {e:#}");
            ERR_START
        }
    }
}

fn jstr(env: &mut JNIEnv, s: &JString) -> Option<String> {
    env.get_string(s).ok().map(Into::into)
}

fn out(env: &mut JNIEnv, s: String) -> jstring {
    env.new_string(s).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

fn guarded<T>(fallback: T, f: impl FnOnce() -> T + std::panic::UnwindSafe) -> T {
    std::panic::catch_unwind(f).unwrap_or(fallback)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_greenart7c3_nostrsigner_fips_FipsNative_nativeStart(
    mut env: JNIEnv,
    _class: JClass,
    nsec: JString,
    options: JString,
) -> jint {
    let (Some(nsec), Some(options)) = (jstr(&mut env, &nsec), jstr(&mut env, &options)) else {
        return ERR_CONFIG;
    };
    let nsec = zeroize::Zeroizing::new(nsec);
    guarded(ERR_START, move || start(&nsec, &options))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_greenart7c3_nostrsigner_fips_FipsNative_nativeGenerateNodeKey(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    match guarded(None, || Some(nvfips::generate_nsec())) {
        Some(nsec) => out(&mut env, nsec),
        None => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_greenart7c3_nostrsigner_fips_FipsNative_nativeStatusJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let status = guarded("{\"running\":false}".to_string(), nvfips::status_json);
    out(&mut env, status)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_greenart7c3_nostrsigner_fips_FipsNative_nativeShare(
    _env: JNIEnv,
    _class: JClass,
    local_port: jint,
) -> jint {
    let Ok(port) = u16::try_from(local_port) else { return ERR_CONFIG };
    if port == 0 {
        return ERR_CONFIG;
    }
    guarded(ERR_START, move || nvfips::export(port))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_greenart7c3_nostrsigner_fips_FipsNative_nativeUnshare(_env: JNIEnv, _class: JClass) -> jint {
    guarded(ERR_START, nvfips::unexport)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_greenart7c3_nostrsigner_fips_FipsNative_nativeStop(_env: JNIEnv, _class: JClass) {
    guarded((), nvfips::stop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nostr_is_always_off() {
        let opts = engine_options(r#"{"public_seeds":true}"#).unwrap();
        assert!(opts.nostr_off);
        assert!(opts.public_seeds);
        assert!(opts.peers.is_empty() && opts.relays.is_empty() && opts.static_peers.is_empty());
        assert!(engine_options("{}").unwrap().nostr_off);
    }

    #[test]
    fn options_outside_the_bunker_set_are_refused() {
        assert_eq!(engine_options(r#"{"nostr_off":false}"#).err(), Some(ERR_CONFIG));
        assert_eq!(engine_options(r#"{"relays":["wss://relay.example"]}"#).err(), Some(ERR_CONFIG));
        assert_eq!(engine_options(r#"{"peers":["npub1x"]}"#).err(), Some(ERR_CONFIG));
        assert_eq!(engine_options("not json").err(), Some(ERR_CONFIG));
    }

    #[test]
    fn loopback_test_bind_passes_through() {
        let opts = engine_options(r#"{"udp_bind":"127.0.0.1","udp_port":47100}"#).unwrap();
        assert_eq!(opts.udp_bind, "127.0.0.1");
        assert_eq!(opts.udp_port, 47100);
        assert!(!opts.public_seeds);
    }

    #[test]
    fn sharing_has_no_total_cap_that_would_turn_the_bunker_off() {
        assert_eq!(engine_options("{}").unwrap().max_serve_bytes, u64::MAX);
        assert_eq!(engine_options(r#"{"max_serve_bytes":1}"#).err(), Some(ERR_CONFIG));
    }
}
