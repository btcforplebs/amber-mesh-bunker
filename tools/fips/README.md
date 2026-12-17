# Amber FIPS bunker: `tools/fips`

Amber can serve NIP-46 over the [FIPS](https://github.com/jmcorgan/fips) mesh
with no Nostr relay. This directory builds the native library behind it,
`libamber_fips.so`.

## What runs where

- **The FIPS node runs inside Amber's own process.** It is upstream FIPS, the
  [v0.5.4 release](https://github.com/jmcorgan/fips/releases/tag/v0.5.4),
  which is published on crates.io as `fips-mesh` 0.5.4 and pinned to that
  exact version in `Cargo.toml`. `Cargo.lock` pins its checksum. The node
  starts when the FIPS bunker is on and stops with Amber.
- **There is no VPN.** The node uses FIPS's app-owned TUN
  (`Node::enable_app_owned_tun`). Mesh IPv6 packets are handed to Amber's
  code instead of a kernel TUN device, so there is no `VpnService`, no VPN
  profile and no system routing change. Other apps on the phone never see
  the mesh.
- **The node has its own key.** Amber generates a random node key
  (`nativeGenerateNodeKey`), wraps it with its own Android Keystore key, and
  refuses to start if it equals any account or signer key. The nsec of an
  account never reaches this library. Relays → FIPS bunker → *Turn off and
  forget node key* deletes it.
- **Nostr is read only.** The node publishes no advert and does no Nostr
  rendezvous; its own Nostr stays off. `src/meet.rs` reads public node
  adverts with a keyless client to pick meeting nodes (`meet/1`).
  `src/lib.rs` accepts only `public_seeds`,
  `udp_bind` and `udp_port` from the app; any other option is refused.

## How mesh traffic reaches the door

```text
client (e.g. Nostr Vault)                 Amber's process
  ws://127.0.0.1:<reader>  ──FIPS mesh──▶  node (app-owned TUN)
                                             │ IPv6 packets
                                             ▼
                                           smoltcp stack (src/vendor/stack.rs)
                                             │ mesh TCP :80 spliced to
                                             ▼
                                           127.0.0.1:<mesh side>  FipsDoorServer (Kotlin)
                                             │ only kind 24133 to a signer key
                                             ▼
                                           Amber's relay client on ws://127.0.0.1:<inner>/<token>
```

- The client dials Amber's node npub and opens TCP to mesh port **80**; the
  bunker link carries `fips=<node npub>&fips_port=80`.
- `src/vendor/stack.rs` is a userspace TCP/IP stack (smoltcp) that ends
  each mesh TCP connection and splices it to one loopback port, the mesh
  side of the door. It is vendored from Nostr Vault (MIT, see the note at
  the top of the file and `src/vendor/LICENSE-HAVEN`).
- `FipsDoorServer` (Kotlin) listens on two loopback ports. The **mesh side**
  is an ephemeral port that only the stack connects to; it accepts only
  NIP-46 requests (kind 24133) addressed to a signer key and subscriptions
  for replies. The **inner side** (7787; debug 7788; benchmark 7789) is
  Amber's own relay URL and requires a random path token, so other apps on
  the phone cannot connect to it or use up its slots.

## Ports and NAT

- **Production: dial out only.** With `public_seeds` the node finds
  meeting nodes with `meet/1` (`src/meet.rs`, fips-signer-kit
  `docs/MEET.md`) and keeps 2 links to them over UDP from an ephemeral port
  (`outbound_only: true`). It opens no listening UDP port, needs no port
  forward or UPnP, and works behind NAT as long as outbound UDP is allowed.
  Clients reach the node by its npub through those nodes. Heartbeat 10 s,
  session idle 900 s.
- **Live check:** `cargo test -- --ignored live` starts a node on the host
  and waits for meeting-node links.
- **Tests: loopback only.** A debug build can bind UDP to `127.0.0.1:<port>`
  (`files/fips_test_udp`) so a client on the same device dials it directly;
  the link then also carries `fips_addr=127.0.0.1:<port>`.
- No TCP port is opened to the network. Both door ports bind 127.0.0.1.

## Rebuilding the library reproducibly

Prerequisites: rustup (the compiler is pinned in `rust-toolchain.toml`,
1.94.1), [`cargo-ndk`](https://github.com/bbqsrc/cargo-ndk), and Android NDK
28.2.13676358.

```sh
cd tools/fips
cargo test                 # bridge, config, meet/1 vectors and stack tests on the host
./build.sh arm64-v8a       # or no argument for every ABI
shasum -a 256 ../../app/src/fips/jniLibs/arm64-v8a/libamber_fips.so
```

`build.sh` builds with `--locked`, `CARGO_INCREMENTAL=0` and
`--remap-path-prefix` for the cargo home and this directory, so the output
does not depend on where the source lives. Two clean builds (`rm -rf
target`) on macOS (arm64) gave the same file:

| ABI | sha256 |
| --- | --- |
| arm64-v8a | `c5c04ff4b6f9263bdf28eec52e165ccf5156acfdb0c0a8a85b82a2abf86d0fac` |

Only `arm64-v8a` is committed. On other ABIs the FIPS option is hidden until
`build.sh` is run for them.
