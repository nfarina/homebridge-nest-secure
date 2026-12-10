<img width="400" height="400" alt="GKrKo97aoAElRXG" src="https://github.com/user-attachments/assets/46180176-099f-493d-893b-61c197f2ac18" />

# homebridge-nest-secure-local

Google shut down the Nest Secure service in April 2024. A Nest Guard on stock firmware still works
if something answers in Google's place, and this Homebridge plugin does that. The Guard and its Nest
Detects then show up in Apple Home:

- **Nest Guard** as a HomeKit security system: arm Home/Away, disarm, alarm state. The keypad
  and its passcodes keep working.
- **Each Nest Detect** as a contact sensor (with tamper), a motion sensor and a battery.
- The Guard still does its own job: entry and exit countdowns, the siren, and saying
  "Front door is open".

The plugin is the Guard's whole "cloud". It runs a small OpenWeave service on one port of your
Homebridge machine and needs no Docker, native modules, root or internet. It's a pure TypeScript
reimplementation of the parts of
[nest-secure-resurrection](https://github.com/osahum/nest-secure-resurrection) that the Guard and
Detects need.

> **Experimental, and not a certified alarm system.** Use at your own risk. Tested on one
> system: a Nest Guard (1st generation, firmware 1.4-7) with three Nest Detects (firmware 1.3-2),
> with Homebridge 2.4 on a Raspberry Pi 2 (Node 22). Nest Tags, the Nest app, multiple Guards and
> Google Home aren't supported.

## What you need

- A **Nest Guard** and any **Nest Detects**, with each device's 6-character **Entry Key**. It's
  printed on the device (on the bottom of the Guard).
- **Homebridge** (1.8 or 2.x, Node 22 or newer) on a machine with a fixed LAN address that the
  Guard can reach on **TCP and UDP port 11095**. Give it a DHCP reservation, because the Guard
  stores this address at enrollment.
- For the one-time Wi-Fi setup: a **Mac or Linux computer with Bluetooth** and Python 3, within
  Bluetooth range of the Guard.

Setup **factory-resets the Guard and every Detect**. They can't be moved off Google's service
without that. You keep the hardware; its old settings, passcodes and pairings are gone.

## Setup

Steps marked **(at the device)** need a person at the Guard or Detect; the rest are commands. The
examples assume the official Homebridge image (storage in `/var/lib/homebridge`, Node at
`/opt/homebridge/bin/node`). Run commands on the Homebridge machine as the user Homebridge runs
as, so it can read the files they create.

```bash
HB=/var/lib/homebridge                            # Homebridge storage directory
NODE=/opt/homebridge/bin/node                     # Homebridge's Node
PLUGIN=$HB/node_modules/homebridge-nest-secure-local
```

### 1. Install the plugin

Install `homebridge-nest-secure-local` from the Homebridge UI, or:

```bash
cd $HB && npm install homebridge-nest-secure-local
```

### 2. Create the service identity

This creates the plugin's own certificate authority, service certificates and access token. The
private keys never leave this directory; anyone who has them can impersonate your Guard's service.

```bash
$NODE $PLUGIN/dist/tools/gen-identity.js $HB/nest-secure/identity
```

Success: `Created a service identity in … (CA id …)`.

### 3. Factory-reset the Guard (at the device)

Hold **2** on the Guard's keypad until it says *"Release to erase all settings"*. It restarts and
pulses blue, waiting for setup over Bluetooth.

### 4. Put the Guard on Wi-Fi over Bluetooth

On the Mac or Linux computer, from a copy of this repository (or the plugin's `tools/ble-setup`
folder):

```bash
python3 -m venv .venv && .venv/bin/pip install bleak
.venv/bin/python tools/ble-setup/guard_ble_provision.py
```

It scans for the Guard, then asks for the Guard's Entry Key and your Wi-Fi name and password.
Success ends with a block that includes `NSR_GUARD_NODE_ID=18b43000…`: that's the **Guard node id**.

The Guard's IP address is in your router's device list, or find it from any machine on the LAN by
its Nest MAC prefix: `arp -an | grep -i 18:b4:30`.

### 5. Configure the plugin and restart Homebridge

Add the platform in the Homebridge UI (plugin settings), or in `config.json`:

```json
{
  "platform": "NestSecure",
  "name": "Nest Guard",
  "guardNodeId": "18b43000xxxxxxxx",
  "identityDir": "/var/lib/homebridge/nest-secure/identity",
  "advertiseHost": "192.168.1.10",
  "users": [
    { "name": "Alex", "pin": "1234" }
  ]
}
```

- `advertiseHost`: the Homebridge machine's LAN address. The Guard connects here.
- `users`: keypad passcodes (4–8 digits). **At least one is required**: the Guard won't arm
  without one, and arm/disarm from Home is done as the first user.
- Optional: `timezone`, `exitAllowanceSec`, `entryAllowanceSec`, and `detects` (step 7).

Restart Homebridge. The plugin must be running before the next step, because the Guard contacts
it during enrollment.

### 6. Enroll the Guard

```bash
$NODE $PLUGIN/dist/tools/enroll.js --guard-ip <Guard IP> --guard <Guard node id> \
  --identity $HB/nest-secure/identity --host <advertiseHost>
```

It asks for the Guard's Entry Key (or reads `$NEST_ENTRY_KEY`). Success:
`Done: the Guard is enrolled with this service.` Within a minute or two the Homebridge log shows
`settings delivered to Guard` and `Guard state: mode=off …`, and the **Nest Guard** security system
appears in Home. The plugin reads the Guard's fabric secret on its own the first time the Guard
connects, and stores it in `$HB/nest-secure/`.

Check: arm and disarm from Home, then at the keypad with a passcode.

### 7. Pair each Nest Detect

For each Detect, start pairing on the Homebridge machine, then reset the Detect:

```bash
$NODE $PLUGIN/dist/tools/pair-detect.js --guard-ip <Guard IP> --guard <Guard node id> \
  --identity $HB/nest-secure/identity --host <advertiseHost> --wait 240
```

It asks for the **Detect's** Entry Key (or reads `$NEST_DETECT_KEY`), then waits.

**(At the device)** Hold the Detect's button until its light turns **yellow** and let go. It
restarts and **pulses blue**. Keep its door or window **closed**. The Detect can stay mounted;
pairing worked from 15 m (50 ft) away in open air.

Success: `Done: Detect 18b43000yyyyyyyy is paired.` Then add it to the plugin config so it gets a
name the Guard can say, and restart Homebridge:

```json
"detects": [
  { "nodeId": "18b43000yyyyyyyy", "name": "Front Door", "placement": "door", "room": "Entryway" }
]
```

- `placement`: `door`, `window` or `wall`.
- `room`: the Guard can say Entryway, Basement, Hallway, Den, Attic, Master Bedroom, Downstairs,
  Garage, Kids Room, Bathroom, Kitchen, Family Room, Living Room, Bedroom, Office, Upstairs, Dining
  Room, Guest House, Shed and Guest Room. Names with front/back/side/garage door, closet, patio or
  deck get a spoken name of their own ("Back door is open").
- `chime: false` stops the Guard chiming when it opens. `motion: false` turns off its motion
  sensing. `home` / `away: false` keep it from setting off the alarm in that mode.
  `armWhenOpen: true` lets the system arm while it's open (see Everyday notes).

After it connects, a new Detect reports its door sensor as uncalibrated and the plugin calibrates it
(log: `calibrating its open/close sensor`). Check: open and close the door and watch the contact
sensor in Home follow.

## Everyday notes

- **Battery changes:** a Detect may come back uncalibrated; the plugin recalibrates it. Keep the
  door closed when you put the battery in. Battery level is estimated from the Detect's hourly
  voltage reading, so it appears in Home within an hour or two.
- **After a Homebridge restart** the Guard and Detects reconnect on their own within a few minutes.
  `used unknown key … sending KeyError` in the log is normal then: it tells them to start a new
  session.
- **Arming with a door open:** the Guard won't arm while a door or window is open, and Home shows
  the arm as failed (the log names the door). For a Detect with `armWhenOpen: true`, arming goes ahead
  anyway, like the Nest app's "arm anyway": that Detect is skipped until it closes, then protected
  again.
- **Back up** `$HB/nest-secure/` (the identity and the Guard's keys). Without the identity, the Guard
  has to be factory-reset and enrolled again.

## Troubleshooting

| Symptom | What to do |
|---|---|
| `enroll.js` says the Guard is busy, for more than a few minutes | Factory-reset the Guard (step 3) and start again from step 4. An interrupted enrollment can leave it busy for good. |
| Nothing in the log after enrolling | Check that the Guard can reach `advertiseHost` on TCP and UDP 11095 (firewall), and that the address hasn't changed. |
| The Guard won't arm (`blocking=[49]` in the log) | No keypad user is configured; add one to `users` and restart. |
| A Detect reads open on a closed door, or never changes | Recalibrate it by hand. Write each line below to `$HB/nest-secure/detect-test-mode`, a few seconds apart: `placementGuidance <node id>` (its light turns green when the magnet is near), then `openCloseTest <node id>`, then `idle <node id>`. The door must be closed. |
| The security system shows a fault in Home and the log says the Guard is not answering commands | Restart Homebridge, and include the log lines around it in a bug report. |
| A Detect never appears after a battery change | It may have lost its pairing: pair it again (step 7). |
| Need the raw messages from a Detect | Create an empty file `$HB/nest-secure/debug`; delete it to stop. |

Moving an enrolled Guard to a different Homebridge machine or identity
(`enroll.js --old-identity <dir>`) is untested on a real Guard. A factory reset and steps 4–7 always
work.

## Development

`npm test` builds and runs the unit tests (TLV, CASE, PASE, WDM and certificate test vectors from
OpenWeave and nest-secure-resurrection). [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) is the build log:
what each Weave trait and command turned out to mean on real hardware, and how each milestone was
proven.

## License

Apache-2.0. `tools/ble-setup` is derived from nest-secure-resurrection (Apache-2.0); its changes are
listed at the top of `guard_ble_provision.py`.
