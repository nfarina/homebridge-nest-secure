# Bluetooth setup for a factory-reset Nest Guard

Puts a factory-reset Guard (pulsing blue) on Wi-Fi over Bluetooth: PASE with the Entry Key,
CreateFabric, AddNetworkV2, EnableNetwork, TestConnectivity. Runs on a Mac or Linux machine with
Bluetooth, near the Guard; the plugin then enrolls it over the LAN (`dist/tools/enroll.js`).

```bash
python3 -m venv .venv && .venv/bin/pip install bleak
.venv/bin/python tools/ble-setup/guard_ble_provision.py          # prompts for Entry Key and Wi-Fi
.venv/bin/python tools/ble-setup/guard_ble_provision.py --status # read-only check
NSR_BLE_DEBUG=1 …                                                 # log every BTP packet
```

Derived from [nest-secure-resurrection](https://github.com/osahum/nest-secure-resurrection)
(Apache-2.0), with the fixes listed at the top of `guard_ble_provision.py`.
