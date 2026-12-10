# homebridge-nest-secure-local — development log

A Homebridge plugin that **is** the Nest cloud for one Nest Guard: it speaks just enough
OpenWeave for the Guard (and its Nest Detects) to treat it as their service, and exposes
the system to Apple Home. Pure TypeScript, no native modules, no root, no Docker.

Reference implementation: `../nest-secure-resurrection` (cited as `NSR:` below).
It is the protocol oracle; this repo re-implements only the parts listed here.

## Why everything can live inside the plugin

- **No TUN device needed.** NSR terminates the Weave tunnel on a Linux TUN interface
  (`service-tun0`) only so OpenWeave's C++ stack can receive Detect traffic as ordinary IPv6.
  The tunnel just carries raw IPv6 packets inside Weave messages. We can parse IPv6 → UDP →
  Weave in userspace and build reply packets the same way. Detect traffic is UDP with Weave
  Reliable Messaging: NSR sends to Detects with `kSendFlag_RequestAck` whenever there is
  no TCP connection (`NSR: wyse_owner_service_v2.cpp` around lines 3409–3530).
- **Crypto is all in Node's built-in OpenSSL**: secp224r1 ECDH/ECDSA (verified with
  `crypto.getCurves()` on Node 26; check the Pi's Node too), AES-128, HMAC-SHA1, SHA-256, HKDF.
  J-PAKE for PASE is plain BigInt math (`NSR: server/enrollment/pase_crypto.py`).
- **Pi constraints** (`armv7l` / `armhf`, 921 MiB RAM): NSR's images are amd64/arm64 only, and
  OpenWeave would have to be cross-compiled. Pure JS sidesteps both.

## Architecture

```
Guard ──TCP 11095──▶ WeaveServer (message layer, CASE responder, sessions)
                      ├─ Directory      ServiceEndpointQuery → "everything is at this host:port"
                      ├─ Pairing        PairDeviceToAccount  → accept the allow-listed Guard
                      ├─ Tunnel         control msgs + IPv6 data ──▶ userspace IPv6/UDP ──▶ Detect sessions
                      └─ WDM            subscribe/notify both ways, custom commands
                                       │
                         GuardState (decoded traits) ◀──▶ Homebridge accessories
                         Settings (PINs, Detect placement) from config.json
```

One process, one port: NSR's three roles (directory, pairing, gateway) run in one
process here, presenting a different service endpoint certificate per endpoint
ID, as NSR's `MultiEndpointCASEAuth` already does for the gateway endpoints.

## Milestones (each ends with something observable; stop at any of them)

**M0 — Prove the hardware with NSR, harvest reference data. ✅ (2026-11-30, partial)**
Spare Guard (node `18b4300000123456`) enrolled against NSR running on the Mac in Apple `container`.
Proven on stock firmware: it accepts our service config + CA, does CASE with our directory and
gateway, opens the tunnel, subscribes to settings (non-PIN settings pushes were ACKed), sends 13
initial trait notifications, then live deltas, and uploads logs over BDX. Not reached: PIN push,
arming and Detect pairing. NSR fetches the fabric secret over access-token CASE, and its device
manager's Identify step is hijacked by `container`'s UDP port forwarding (see
`docs/M0-reference-run.md`). Data: `reference/` (logs with WDM hex, decoded state, BDX logs, PKI).

**What M0 changed in the plan:**
- **The Guard won't arm without PINs.** It raises blocking issue 49 `CredentialsProblem` until the
  service pushes UserPincodesSettingsTrait 0x0E01. PIN push moves from M3 into M2.
- **Fabric secret: use an access-token CASE session, not PASE.** `GetFabricConfig` over an Entry Key
  (PASE) session is refused with `Common:AccessDenied`, even on a brand-new fabric before any service
  pairing (tested 2026-11-30); the Guard also dropped the BLE link afterwards. The Guard trusts the
  access-token certificate from our service config, so the plugin connects straight to the Guard's IP
  (no Identify step, so no NAT issue) and does CASE with our initiator (proven against real OpenWeave in
  M1) using the access token's cert/key, then calls `GetFabricConfig`.
- **The Guard did CASE with the gateway over UDP/WRM** (no TCP connection on those messages), so
  the plugin must serve UDP 11095 with reliable messaging, not just TCP.
- **Enrollment over BLE is in hand.** `guard_ble_provision.py` (fixed in the NSR clone: WoBLE
  handshake order, BTP acks/windows, Identify payload) does PASE + CreateFabric + Wi-Fi from a Mac.
  It's the reference for our own enrollment tool.

**M1 — Guard completes CASE with the plugin and queries the directory.**
TLV ✅ · Weave message header encode/decode · TCP framing · AES-128-CTR + HMAC-SHA1 message
encryption · Weave certificate TLV ↔ X.509 fields · CASE responder (ECDH secp224r1, key
confirmation) · directory response (`NSR: wyse_owner_service_v2.cpp:327-413`).
Requires re-enrolling the Guard with a service config pointing at the Pi (see "Enrollment").
Exit: log line "directory answered Guard 18b43000…". **This is the riskiest milestone; if it
stalls on byte-level crypto mismatches, that's the moment to decide whether to continue.**

**M1 — done (2026-11-30).** Our CASE + message layer interoperates with real OpenWeave (NSR's
directory with its self-test CA hook, both configs; `src/tools/case-probe.ts`), and the real Guard
did CASE with our TypeScript directory (`src/tools/dev-server.ts`) during re-enrollment, sent an
encrypted ServiceEndpointQuery and followed our answer to NSR's gateway. Also proven:
`src/tools/fabric-secret.ts` (our CASE initiator + access token, straight to the Guard) reads the
fabric secret. With it, NSR's gateway pushed UserPincodesSettingsTrait, blocking issue 49 cleared, and
keypad arm/disarm with the PIN works. API arm/disarm = WDM custom command to trait profile 0x235a0303,
schema v5, command type 1 (`reference/m1-app.log`).

**M2 — Read-only Guard in Apple Home.** Tunnel open handshake (`NSR: patches/MockTunnelServer.cpp`
`HandleTunnelControlMsg`) · inbound WDM SubscribeRequest (0x24) from the Guard → reply with the
settings notification, then subscribe back to the Guard's live traits (`kGuardLiveTraits`,
`NSR: wyse_owner_service_v2.cpp:692`) · decode SecurityTrait 0x0E06 (arm mode/state, alarm
state) · PIN push (UserPincodesSettingsTrait 0x0E01, ApplicationKeysTrait 0x001D; PINs encrypted
with Passcode Config2 using keys derived from the fabric secret,
`NSR: wyse_owner_service_v2.cpp:1313-1540, 1814-1950`). Without it the Guard refuses to arm ·
HomeKit SecuritySystem (current state only).
Exit: arming at the keypad shows up in the Home app.

**M2 — done (2026-12-01).** The plugin (in Homebridge on the Mac) is the Guard's whole service:
directory, tunnel (terminated in userspace: IPv6/UDP inside tunneled-data messages), CASE over TCP and
over UDP/WRM inside the tunnel, KeyError for stale sessions, WDM mutual subscription, settings push
including PINs (Passcode Config2, matching OpenWeave's vectors byte for byte), automatic fabric-secret
fetch on first tunnel, and a HomeKit SecuritySystem that follows keypad arm/disarm live.
Learned on the real Guard:
- SecurityArmTrait 0x235a0303: field 1 = mode (1 off, 2 home, 3 away); **field 3 = transition flag**
  (2 during the exit countdown, 1 once settled); field 7 = time of the last change. NSR's "arm state"
  mapping (1 = disarmed) is wrong.
- SecurityAlarmingTrait 0x235a0301 field 1 = 1 none / 2 prealarm (entry countdown) / 3 alarming.
- The Guard's SubscribeRequest carries no subscription id (the service assigns one) and asks for 20
  settings traits; NSR (and we) answer 13.
- After a service restart the Guard keeps using its old session keys until it gets a KeyError. If its
  previous subscription went unanswered, it backs off for several minutes before re-subscribing.
- The Guard tries BDX log uploads and Time sync; both are unanswered for now.

**M3 — Control. ✅ (2026-12-01)** HomeKit target state → WDM CustomCommandRequest (0x29) to
SecurityArmTrait 0x235a0303 schema v5, command 1, args {1: mode, 2: {1: 4 (remote app), 2: user
ResourceId}}. The Guard answers CustomCommandResponse (0x2a). Home shows "Arming…" during the exit
countdown, then Away/Stay; disarm works (iOS requires an unlocked device).

**Own enrollment — done (2026-12-01), except PKI generation.** `dist/tools/enroll.js` (PASE in
TypeScript over the LAN, service config builder, Unregister/RegisterServicePairAccount) plus the
plugin's pairing endpoint enrolled a factory-reset Guard end to end; `tools/ble-setup/` (fixed Python
BLE tool) puts a reset Guard on Wi-Fi. Everything runs on one port (11095). Learned:
- Over PASE the Guard refuses UnregisterService (AccessDenied) whether or not it has a service;
  unregister needs a CASE session with the access token of the service it's registered to.
- After its service changes the Guard closes connections and answers Busy (Common 0x40) for a while.
  An interrupted RegisterServicePairAccount can leave it Busy indefinitely; a factory reset clears it.
- The Guard also answers GetFabricConfig with Busy right after enrollment; the plugin retries.
- The Guard drops an idle BLE link quickly (while a user types Wi-Fi credentials).
- A factory reset creates a new fabric (and fabric secret); the plugin keys its stored secret by the
  fabric id from TunnelOpenV2 and re-reads it when that changes.

**PKI generation — done (2026-12-01).** `src/weave/x509.ts` rebuilds the X.509 TBS that Weave
certificate signatures cover (port of WeaveToX509.cpp; all nine weave-tool certs verify), and
`dist/tools/gen-identity.js` creates a CA, endpoint certs and access token. Real OpenWeave (NSR's
directory, self-test CA hook) accepted a generated CA, directory cert and device cert. Key ids are the
last 8 bytes of SHA-1 of the public key, matching the weave tool.

**On the Pi — done (2026-12-01).** Installed in the Pi's Homebridge from `npm pack`, its own identity
generated there (private keys never left it), the Guard factory-reset, put on Wi-Fi with
`tools/ble-setup`, and enrolled to the Pi with `enroll.js` from the Mac (public certs only). No NSR
code or output is used any more.
- Moving a Guard with Unregister + Register raced the Guard's teardown twice, leaving it stuck Busy
  (factory reset needed). `enroll.js --old-identity` now uses **UpdateService** (re-points the
  registration in place, via the old access token) — *not yet tested on a real Guard*. The
  unregister fallback now waits 60 s before registering.

**Loose ends:** BDX log upload (the Guard retries SendInit every minute; unanswered), Time sync, a
"Guard offline" fault when the tunnel drops, Guard cert chain validation (allowlist only today).

**M4 — Detects.** Userspace IPv6/UDP + WRM over the tunnel · Detect subscribe/notify
(`HandleDetectWdmMessage`, line ~3549) · shared CASE session (Detects reuse the Guard's
CASE session key, `MaybeProbeSharedCaseWdm`) · decode SecurityOpenCloseTrait 0x235A020A and
AmbientMotionTrait 0x235A0201 → HomeKit ContactSensor / MotionSensor / Battery.
Exit: opening a door flips a contact sensor in Home.

**M4 — done (2026-12-01).** The Back Door Detect reports open/close live to Home; the Guard knows it
as a peer (speaks "Back door is open", tracks it in its issue list).
- SecurityOpenCloseTrait 0x235A020A field 1: **1 closed, 2 open, 3 uncalibrated**. A battery pull
  clears the calibration: the Detect then reports 3 and sends no open/close changes until an
  openCloseTest (DetectInstallationStateTrait 0x235A0205 command 1, `{1: 3}`), which the plugin sends
  when `detect-test-mode` in its storage folder contains `openCloseTest`.
- The Guard needs each Detect in PeerDevicesSettings, plus DeviceLocatedSettings and
  SecurityChimeSettings 0x235A0250 per Detect and per-Detect intrusion rules; then it subscribes to 22
  settings traits. Spoken names come from predefined annotations (located-settings tags 3/6/8).
- The Detect subscribes to 9 settings traits; 0x235A0203, 0x235A0207 and 0x235A0243 are unknown and
  left unanswered (empty structs are accepted with no visible effect).
- The plugin calibrates a Detect itself when it reports 3 (at most hourly): placementGuidance,
  openCloseTest, then idle. The openCloseTest alone, straight from 3, left a factory-reset Detect
  reading open on a closed door; the three steps by hand fixed it.
  Seen on the basement Detect: the openCloseTest straight from 3 stays in mode 3 (0x235A0205
  `{1: 3}`), reports open and streams 0x235A0220 samples every second; after placementGuidance the
  test finishes at once (mode back to 1, open/close 3 → 1). The light can stay green (placement
  guidance) until an explicit idle command, even when the Detect already reports mode 1. While the
  door was open, the test after placementGuidance was refused with status 0x3 on profile 0x235A0205.
- Diagnostics: while `<storage>/nest-secure/debug` exists, raw Detect notifications log at info level.
- A Detect whose Guard was factory-reset must be factory-reset too (hold its button until the light
  turns yellow; it reboots and pulses blue) and paired with `pair-detect`. Pairing worked from 50 ft.
- Battery: BatteryAlgoLogTrait 0x235A0240 events, hourly: `{1: V Q14, 2: °C×100, 3: temp-compensated
  V Q14, 4: ESR Ω Q12}`; BatteryPowerSourceTrait 0x1C field 32 is the replacement indicator. HomeKit
  level maps 2.6–3.1 V to 0–100%; low below 2.8 V or when the Detect asks for a replacement.

**Since M4 (2026-12-02 to 12-05):** Detect pairing (`dist/tools/pair-detect.js`, EC-JPAKE PASE),
HomeKit arm requests serialized (one in flight, newest wins) with the sender logged, Detect open/close
also taken from the Guard's facts (SecurityAlarmingTrait event 3), all three of the household's
Detects paired, published as `homebridge-nest-secure-local`.

**Later / maybe:** BDX log upload, Time sync, Guard offline fault, battery ESR warnings.

## Enrollment

The service config written into the Guard names one directory host:port and the CA it
trusts. Moving the Guard from NSR-on-Mac (M0) to the plugin-on-Pi means enrolling again
with the Entry Key, with a service config pointing at the Pi. Plan: reuse the M0 PKI files in
the plugin, and add a small `scripts/enroll` path once the plugin answers directory + pairing.
Until then, NSR's tooling can do the client side.

## Non-goals

Mobile apps, web UI, remote access (Apple Home hub covers it), Google Home, NFC Tags,
event history, multiple Guards.

## Conventions

- TypeScript → CommonJS in `dist/` (Homebridge 1.8 and 2.x both load it). Runtime deps: none.
  Target Node 22 (the Pi runs Homebridge's bundled Node 22.22 at `/opt/homebridge/bin/node`).
- `npm test` builds and runs `node --test` on `dist/**/*.test.js`.
- Test vectors from the NSR Python code live in `test/fixtures/`, regenerated by `scripts/`.

### Arming with open sensors (verified on hardware)

- SecurityArmTrait command 1 takes an optional argument 3: an array of entries copied from list 2 of
  the issue trait 0x235a0306 (`{1: 1, 2: node id, 3: ts}`, the open sensors). With it the Guard arms
  and skips those sensors until each one closes; after closing, opening it starts the entry countdown.
- The CustomCommandResponse payload is `{1: id, 2: {1: result}}`. Result 1 = armed; 3 = not armed
  (open sensors without argument 3). The Guard sends a response either way, so the plugin checks it.
- The Guard sends **partial** trait updates: the data element's path continues past the instance
  (e.g. `.../2` for list 2 only of 0x235a0306). They must be merged into the stored trait
  (`mergeTrait`), not replace it.
- The plugin only bypasses Detects configured with `armWhenOpen`; with any other sensor open it refuses
  before sending the command, naming the open sensors in the log.

### Tunnel reconnects (verified on hardware)

- The Guard sometimes reopens its tunnel on a new TCP connection (seen after ~18 h) and keeps using
  the CASE sessions and WDM subscriptions it already has inside it: no new SubscribeRequest. Anything
  sent on the old connection is lost while notifications keep arriving on the new one, so the link
  looks healthy. Tunneled flows now always send through the gateway's newest tunnel connection.
- An unanswered arm command sets `unresponsive`, which shows as a fault on the HomeKit security
  system until the Guard answers again or resubscribes.

