# M0 — enroll the spare Guard against NSR (reference run)

Goal: prove the hardware works with a self-hosted service, and keep the bytes we'll
need as test vectors for M1–M3. Everything lands in `reference/` (git-ignored).

## 0. Start the stack (Mac on the same LAN as the Guard)

```bash
container system start          # once per boot
scripts/nsr-reference.sh up     # NSR_HOST_IP defaults to en0's address
scripts/nsr-reference.sh token  # access key for the portal
```

The Mac's address is written into the Guard's service config, so it must not change
during M0 (a DHCP reservation helps). If the macOS firewall is on, allow incoming
connections when prompted. The Guard must reach TCP+UDP 11095–11097.

## 1. Factory-reset the spare Guard

It is probably still registered to the dead Nest cloud. Hold **2** on the keypad until it
says *"Release to erase all settings"*. It then pulses blue.

## 2. Put it on Wi-Fi over Bluetooth

NSR's Chrome Web Bluetooth flow fails on macOS ("GATT operation failed"). Its CLI tool had
the same bug: it subscribed to C2 before writing the capabilities request to C1, and the
Guard drops the connection. Its BTP engine also never acked the Guard's handshake
indication (seq 0) or its stand-alone acks, and it overran the Guard's 3-packet window, so
the Guard could never send its PASE reply. The local clone's WoBLE framer/transport is rewritten
to follow OpenWeave `BLEEndPoint.cpp`. Set `NSR_BLE_DEBUG=1` to log every BTP packet. Its Identify
requests were also empty; OpenWeave drops any IdentifyRequest that isn't exactly 16 bytes,
so they now send the "match any" criteria. Use the CLI. It prompts for the Entry Key and Wi-Fi password, so run it in your own
terminal:
`python3 -m venv .venv && .venv/bin/pip install bleak && .venv/bin/python ../nest-secure-resurrection/server/enrollment/guard_ble_provision.py`

In Chrome's picker the Guard shows up as a 5-character code (ours: `N0BQW`). Identify it by
its `0xFEAF` service data: vendor `0x235A`, product `0x000C`. A connection that ends without
PASE makes the Guard announce "there was a problem adding Nest Guard". That's harmless; it
keeps advertising.

## NSR v1.1.1 image bugs worked around by `scripts/nsr-reference.sh`

- `python3-six` is missing, so the OpenWeave Python binding fails ("OpenWeave library is not
  available"). It's installed at start.
- The pairing SQL uses `unixepoch()`, which needs SQLite ≥ 3.38, and the image has 3.37.2. The
  Guard gets `Common:32` (InternalServerProblem) on PairDeviceToAccount. Debian 12's arm64
  libsqlite3 3.40.1 is mounted via `LD_LIBRARY_PATH`.
- OpenWeave allows 2 TCP connections per source IP, and everything through `container`'s port
  forwarding comes from 192.168.64.1. The wizard's health probes go straight to container IPs
  so they don't use up the Guard's slots.
- The wizard's scan labels any Nest Weave node a "Nest Guard". Check the node ID against the
  Bluetooth scan or the Wi-Fi MAC (our Guard: node `18b43000003e8784`, MAC `18:b4:30:3e:87:84`).

## 3. Start a capture, then enroll

```bash
sudo tcpdump -i en0 -w reference/m0-enroll.pcap host <guard-ip>
```

The PASE/CASE handshakes and certificates are plaintext in this capture. That's the
byte-level reference for M1.

Wizard Step 1: **Search again** (or type the Guard's IP), enter its Entry Key, confirm the
server address, then **Set up my Guard**. Step 2: timezone + master passcode. Skip Steps
3–4 (Detects and phone) for now. Stop tcpdump once the dashboard shows **Guard online**.

## 4. Check it works

From the dashboard, arm and disarm. At the keypad, arm, then disarm with the passcode.

## 5. Keep the evidence

```bash
for n in app directory pairing; do container logs nsr-$n > reference/m0-$n.log; done
```

`reference/nsr-data/` already holds the PKI (`service-identity-v2/`), `guard-settings.json`
(fabric secret, app keys, PINs) and the decoded WDM state. The gateway log contains the
WDM payload hex for the settings push and the Guard's notifications.

`scripts/nsr-reference.sh down` stops everything. Data is kept.
