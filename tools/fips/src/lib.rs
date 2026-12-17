//! JNI bridge for Amber's FIPS bunker (`com.greenart7c3.nostrsigner.fips.FipsNative`).
//!
//! The node is upstream FIPS (`fips-mesh` 0.5.4 from crates.io, the v0.5.4
//! release of https://github.com/jmcorgan/fips) running inside Amber's
//! process with an app-owned TUN: no VpnService, no kernel TUN device. Mesh
//! TCP is terminated by a userspace smoltcp stack (`vendor/stack.rs`) and
//! spliced to one loopback port, Amber's bunker door. This bridge only
//! narrows what Amber may ask of it:
//!
//! - Nostr is always off: no advert, no rendezvous, no relay.
//! - The node key is passed in by the app and is never an account key; the
//!   app checks that before calling `start`.
//! - Only `start`, `share`, `unshare`, `status`, `stop` and key generation
//!   are exposed.

mod engine;
mod node;
mod vendor;

use jni::JNIEnv;
use jni::objects::{JClass, JString};
use jni::sys::{jint, jstring};

const ERR_CONFIG: jint = -1;
const ERR_START: jint = engine::ERR_START;

fn options(raw: &str) -> Result<engine::Options, jint> {
    serde_json::from_str(raw).map_err(|_| ERR_CONFIG)
}

fn start(nsec: &str, raw_opts: &str) -> jint {
    let opts = match options(raw_opts) {
        Ok(o) => o,
        Err(code) => return code,
    };
    init_logging();
    match engine::start(nsec, &opts) {
        Ok(()) => 0,
        Err(e) => {
            tracing::warn!("amber fips start: {e:#}");
            ERR_START
        }
    }
}

fn init_logging() {
    #[cfg(target_os = "android")]
    {
        use tracing_subscriber::layer::SubscriberExt;
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            if let Ok(layer) = tracing_android::layer("AmberFips") {
                let filter = tracing_subscriber::EnvFilter::new("info");
                let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry().with(filter).with(layer));
            }
        });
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
    match guarded(None, || Some(engine::generate_nsec())) {
        Some(nsec) => out(&mut env, nsec),
        None => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_greenart7c3_nostrsigner_fips_FipsNative_nativeStatusJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let status = guarded("{\"running\":false}".to_string(), engine::status_json);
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
    guarded(ERR_START, move || engine::share(port))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_greenart7c3_nostrsigner_fips_FipsNative_nativeUnshare(_env: JNIEnv, _class: JClass) -> jint {
    guarded(ERR_START, engine::unshare)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_greenart7c3_nostrsigner_fips_FipsNative_nativeStop(_env: JNIEnv, _class: JClass) {
    guarded((), engine::stop)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(raw: &str) -> fips::Config {
        let opts = options(raw).unwrap();
        engine::mesh_config(&engine::config_yaml(&opts).unwrap()).unwrap()
    }

    #[test]
    fn nostr_is_always_off_and_the_default_dials_out_only() {
        let cfg = config("{}");
        assert!(!cfg.node.rendezvous.nostr.enabled);
        assert!(!cfg.node.rendezvous.nostr.advertise);
        assert!(cfg.peers.is_empty());
        let yaml = engine::config_yaml(&engine::Options::default()).unwrap();
        assert!(yaml.contains("outbound_only: true"), "{}", *yaml);
    }

    #[test]
    fn public_seeds_are_the_only_peers() {
        let cfg = config(r#"{"public_seeds":true}"#);
        assert_eq!(cfg.peers.len(), engine::PUBLIC_SEEDS.len());
        assert!(!cfg.node.rendezvous.nostr.enabled);
    }

    #[test]
    fn options_outside_the_bunker_set_are_refused() {
        assert_eq!(options(r#"{"nostr_off":false}"#).err(), Some(ERR_CONFIG));
        assert_eq!(options(r#"{"relays":["wss://relay.example"]}"#).err(), Some(ERR_CONFIG));
        assert_eq!(options(r#"{"max_serve_bytes":1}"#).err(), Some(ERR_CONFIG));
        assert_eq!(options("not json").err(), Some(ERR_CONFIG));
    }

    #[test]
    fn loopback_test_bind_passes_through() {
        let yaml = engine::config_yaml(&options(r#"{"udp_bind":"127.0.0.1","udp_port":47100}"#).unwrap()).unwrap();
        assert!(yaml.contains("bind_addr: \"127.0.0.1:47100\"") && !yaml.contains("outbound_only"), "{}", *yaml);
        assert!(engine::config_yaml(&options(r#"{"udp_bind":"not-an-ip","udp_port":1}"#).unwrap()).is_err());
    }

    #[test]
    fn a_generated_node_key_round_trips() {
        let nsec = engine::generate_nsec();
        assert!(nsec.starts_with("nsec1"));
        assert!(fips::decode_nsec(&nsec).is_ok());
    }
}
