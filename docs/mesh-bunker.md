# Amber Mesh Bunker: NIP-46 over FIPS, no relays

Hi! This branch adds one new kind of NIP-46 bunker to Amber. A client reaches
it over the [FIPS](https://github.com/jmcorgan/fips) mesh, end to end
encrypted, with **no Nostr relay** in the path. Everything else in Amber
(NIP-55, the relay bunker, the local bunker relay, permissions) works as
before, and the new code stays off until a user turns it on.

## Why

A relay bunker needs a relay that both sides can reach. That relay sees who
talks to whom and when, and if it goes down, signing stops. With FIPS, no
Nostr relay sees the request. Mesh nodes on the route (today the public
meeting nodes Amber's node links to, see below) forward encrypted packets: they can't read the request, but they can see
that two nodes talk, when, and how much.
[Nostr Vault](https://github.com/btcforplebs/nostr-vault) on Android already
signs in with these links, and Clave on iOS does the same thing.

## How a user sees it

Add a nsecbunker → turn on **Over FIPS mesh (no relays)** → Create. The link
looks like this:

```text
bunker://<signer pubkey>?fips=<node npub>&fips_port=80&secret=<secret>
```

It has no `relay=`. If the node isn't running, Amber shows no link, and
there is never a relay fallback. **Relays → FIPS bunker** shows the node's
status and has *Turn off and forget node key*.

## What runs where

- **The FIPS node runs inside Amber's own process.** The native library
  `libamber_fips.so` (`tools/fips`) is built from upstream FIPS
  [v0.5.4](https://github.com/jmcorgan/fips/releases/tag/v0.5.4), which is
  published on crates.io as `fips-mesh` and pinned as `=0.5.4`. `Cargo.lock`
  pins its checksum. It starts when the FIPS bunker is on and stops with
  Amber.
- **There is no VPN.** The node uses FIPS's app-owned TUN, so it needs no
  `VpnService`, no VPN profile and no system routing change. Other apps
  never see the mesh.
- **The node has its own key and never touches the nsec.** The node key is
  random, wrapped by its own Android Keystore key, and refused if it equals
  any account or signer key. Account keys stay where they always were;
  signing still goes through `Account.sign()` and the normal permission
  checks.
- **The node never publishes to Nostr.** It sends no advert and does no
  Nostr rendezvous or traversal offer. To find meeting nodes it only
  *reads* public FIPS node adverts (`meet/1`, below) with a client that
  holds no key, so it can't sign or send an event. Rust accepts only
  `public_seeds`, `udp_bind` and `udp_port` from Kotlin, and tests refuse
  anything else.

```text
client ──FIPS mesh──▶ node (in Amber) ──▶ smoltcp stack ──▶ 127.0.0.1:<mesh side>
                                                              FipsDoorServer
                                                                   │
                       Amber's relay client ◀── ws://127.0.0.1:<inner>/<token>
```

- The client dials the node npub on mesh port **80**.
- A userspace TCP stack (`tools/fips/src/vendor/stack.rs`, MIT, vendored from
  Nostr Vault with a source note) splices each mesh TCP connection to the
  door's **mesh side**, an ephemeral loopback port.
- `FipsDoorServer` is a guarded version of Amber's local bunker relay
  (`LocalRelayCommandHandler`). Amber's own relay client connects to its
  **inner side**: port 7787 (debug 7788, benchmark 7789), with a random path
  token. From there the request is handled like any other NIP-46 request.

## Ports and NAT

- **Dial out only.** In production the node's UDP transport is
  `outbound_only`: it dials from an ephemeral port and opens no listening
  port. It works behind NAT with no port forward or UPnP, as long as
  outbound UDP is allowed.
- **Meeting nodes (`meet/1`).** No address is shipped. On start the node
  reads kind 37195 FIPS adverts from `relay.damus.io`, `nos.lol`,
  `temp.iris.to` and `relay.btcforplebs.com` (read only, 5 s each), keeps
  those with a public IPv4 UDP endpoint, ranks them by
  `sha256("fips-meet/1" || pubkey)` and links to the first 2 that answer
  (at most 6 tries, 5 s each; a miss is skipped for 10 min). Every app using
  [meet/1](https://github.com/btcforplebs/fips-signer-kit/blob/main/docs/MEET.md)
  ranks the same way, so a client and this bunker land on the same node.
  It reads the relays again on the first loss of every link (never less
  than 1 min after the last read, so a link that keeps dropping can't make
  it download again and again); while nothing
  links it re-dials from the ranking it has and reads again only after
  10 min, doubling to 60 min (a read is about 1 MB). A lost link is replaced
  from the current ranking. With no relay answering it retries after 1 min
  and uses the last read for up to 24 h. The rule is tested against fips-signer-kit's `vectors/meet.json`
  (`tools/fips/tests/vectors/meet.json`).
- **Keep-alive.** Link heartbeat every 10 s (carrier NAT can drop a quiet
  UDP mapping after 30 s), session idle 900 s, the same as the iOS FIPS
  Node.
- **Control socket.** `meet/1` makes links and reads their state through
  the node's control socket, a Unix socket in the app's private
  `no_backup/fips/` directory. The JNI status carries `meet`: state,
  candidate count and the links (npub, rank, up, srtt).
- **Status in the app.** Relays → FIPS bunker lists the meeting nodes from
  that link list (rank, short npub, up/down, round trip), refreshed every
  5 s, or says it is still looking or can't find one.
- **No network-facing TCP.** Both door ports bind `127.0.0.1`. The inner side
  answers 404 to anyone without the token, so other apps on the phone can't
  use it or hold its slots.
- Debug builds can bind UDP to `127.0.0.1:<port>` (`files/fips_test_udp`) for
  on-device tests; the link then also carries `fips_addr=`.

## What the door lets through from the mesh

- `EVENT` only of kind 24133, and only if every `p` tag is a signer key on
  this phone. Messages over 64 KiB close the connection.
- `REQ` only for kind 24133 replies to keys that aren't signer keys, and a
  reply is delivered only to a connection that proved it holds that key: a
  fresh (60 s), verified, never-seen request signed by it.
- Clients paired through the door keep their connections (at most 2 each).
  A client whose connect just passed the secret check is protected the same
  way for 10 minutes, so strangers can't push it out while the user
  approves; if approval takes longer, it falls back to an unproven slot.
- Strangers share 8 unproven slots that expire after 120 s. Connections that
  proved no key are evicted first, but that alone doesn't protect a pairing
  client (anyone can sign with a throwaway key); the 10-minute protection
  above does.
- No total serve cap, so a stranger can't switch sharing off. Each visitor
  is limited to 256 MiB per sharing session, and a watcher shares the door
  again if sharing ever stops.
- Client icons from a connect through the door are not fetched. The door
  token is redacted from logcat, from new rows in the in-app log, from the
  log view and from *Share logs*. Rows saved before the redaction was added
  keep it in the log database, but the log view and *Share logs* still hide
  it.

## Rebuilding the native library

The compiler is pinned (`rust-toolchain.toml`, 1.94.1). You also need
`cargo-ndk` and NDK 28.2.13676358.

```sh
cd tools/fips
cargo test
./build.sh arm64-v8a      # no argument: every ABI
shasum -a 256 ../../app/src/fips/jniLibs/arm64-v8a/libamber_fips.so
# ba1661c27a220668e80ff3f6270f845ce56752713d78b5245a49ec2d0621a7a2
```

The build uses `--locked` and remaps local paths, and two clean builds gave
the same file. [`tools/fips/README.md`](../tools/fips/README.md) has the
details.

## Review status

- Reviewed by Tron. A replay lockout, a serve cap that switched sharing off,
  local apps holding the door's slots, and the door token in exported logs
  were all fixed, and Tron passed each fix.
- Second review by Ted. A stranger reading a client's reply traffic (A-S1)
  and a stranger evicting a client while it pairs (A-S2) are fixed here,
  with tests. Tron re-checks next.
- Emulator proof: Nostr Vault signed in and posted through this bunker with
  both apps blocked from sending anything off the device, and Amber sent 0
  packets out.

## Known limits

- Only `arm64-v8a` is committed. Other ABIs hide the option until
  `build.sh` is run for them.
- Reaching the node by npub through a meeting node hasn't been tested end
  to end with a client yet; the proofs used a loopback address. The
  emulator did link to 2 public meeting nodes 13 s after start.
- No `meet/1` re-run on a network change: on the emulator, both meeting-node
  links were heard again 2-3 s after every Wi-Fi/cell switch (5 times each
  way) without one, so the node's own roaming covers it. A real carrier
  switch (new public IP) is still to be checked on a phone.
- The node, the stack and the nsec share Amber's process. The engine API
  never sees the nsec, but a memory-safety bug anywhere in the process could.
  Most of the code is Rust.
- The engine still lets one mesh peer open 6 connections. Lowering that to
  3 needs a library rebuild.
- The door token is never rotated. It only opens the inner side, which
  carries ciphertext and can't forge signatures.
