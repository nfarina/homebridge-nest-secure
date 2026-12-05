#!/usr/bin/env python3
# Derived from nest-secure-resurrection (https://github.com/osahum/nest-secure-resurrection),
# Apache License 2.0. Changes in homebridge-nest-secure-local: WoBLE handshake order (write C1 before
# subscribing C2), BTP acks and receive windows per OpenWeave BLEEndPoint.cpp, 16-byte Identify
# requests, Wi-Fi credentials asked before connecting (the Guard drops an idle BLE link).
"""First-time BLE (WoBLE + PASE) provisioning tool for a factory-reset Nest Guard.

Works cross-platform on Linux (BlueZ) and macOS using `bleak` (`pip install bleak`).
Handles:
  1. Scanning BLE (`0xFEAF`) to discover a Nest Guard and extract its 16-hex Node ID
  2. Establishing an encrypted Weave PASE session using the printed 6-char Entry Key
  3. Creating a new Weave Fabric (`CreateFabric`) if the Guard was factory-reset
  4. Provisioning home Wi-Fi (`AddNetworkV2` -> `EnableNetwork` -> `TestConnectivity`)
  5. Printing `NSR_GUARD_NODE_ID` and `NSR_FABRIC_ID` for `server/setup.sh`
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass
import getpass
import hashlib
import hmac
import secrets
import struct
import sys
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from pase_crypto import (
    G,
    P,
    Q,
    bignum_sha1,
    bn_from_le,
    bn_to_le_fixed,
    hkdf_sha1,
    jpake_gen_zkp,
    jpake_verify_zkp,
    weave_aes128_ctr,
    weave_bn_hash_bytes,
)
from weave_tlv import TLVReader, TLVWriter

WOBLE_SERVICE_UUID = "0000feaf-0000-1000-8000-00805f9b34fb"
WOBLE_C1_UUID = "18ee2ef5-263d-4559-959f-4f9c429f9d11"  # Client -> Guard (write)
WOBLE_C2_UUID = "18ee2ef5-263d-4559-959f-4f9c429f9d12"  # Guard -> Client (indicate/notify)
WOBLE_HANDSHAKE_REQ = bytes([0x6E, 0x6C, 0x23, 0x00, 0x00, 0x00, 0xF7, 0x00, 0x06])

NEST_VENDOR_ID = 0x235A
NEST_GUARD_PRODUCT_ID = 0x000C

# IdentifyRequest must be exactly 16 bytes (OpenWeave IdentifyRequestMessage::Decode) or the Guard
# silently drops it: TargetFabricId=kTargetFabricId_Any, TargetModes=Any(0), vendor/product=any.
IDENTIFY_ANY = struct.pack("<QIHH", 0xFFFFFFFFFFFFFFFF, 0, 0xFFFF, 0xFFFF)


class ProvisionError(RuntimeError):
    """Base error for Nest Guard BLE provisioning."""


class AuthenticationError(ProvisionError):
    """PASE authentication or session integrity error."""


class ExchangeError(ProvisionError):
    """Malformed or unexpected Weave exchange response."""


class StatusReportError(ExchangeError):
    def __init__(self, profile: int, code: int):
        self.profile = profile
        self.code = code
        super().__init__(f"Weave StatusReport error profile=0x{profile:08x} code=0x{code:04x}")


@dataclass(frozen=True)
class Request:
    name: str
    profile: int
    message_type: int
    payload: bytes


def parse_feaf_guard_info(raw: bytes) -> dict[str, Any] | None:
    """Decode Nest Guard WoBLE 0xFEAF service data (17 bytes).

    Format observed on stock Nest Guard firmware:
      byte 0     : 0x10 (WoBLE device info)
      bytes 1..3 : version / flags
      bytes 4..5 : vendor_id (LE uint16, 0x235A = Nest)
      bytes 6..7 : product_id (LE uint16, 0x000C = Nest Guard)
      bytes 8..15: node_id (LE uint64)
      byte 16    : pairing / status flags (optional)
    """
    if len(raw) < 16 or raw[0] != 0x10:
        return None
    vendor_id, product_id, node_id = struct.unpack_from("<HHQ", raw, 4)
    if vendor_id != NEST_VENDOR_ID or product_id != NEST_GUARD_PRODUCT_ID or node_id == 0:
        return None
    status_flags = raw[16] if len(raw) >= 17 else None
    return {
        "vendor_id": vendor_id,
        "product_id": product_id,
        "node_id": node_id,
        "node_id_hex": f"{node_id:016x}",
        "status_flags": status_flags,
    }


def build_wifi_network_info(ssid: str, password: str) -> bytes:
    """Encode OpenWeave NetworkProvisioning NetworkInfo TLV for WPA2-Personal Wi-Fi."""
    ssid_bytes = ssid.encode("utf-8")
    password_bytes = password.encode("utf-8")
    if not 1 <= len(ssid_bytes) <= 32:
        raise ValueError("Wi-Fi SSID must be 1-32 UTF-8 bytes")
    if not 8 <= len(password_bytes) <= 63:
        raise ValueError("WPA2 Wi-Fi password must be 8-63 UTF-8 bytes")
    profile = 0x00030000  # 196608 (NetworkProvisioning)
    writer = TLVWriter()
    writer.startStructure((profile, 32))
    writer.put((profile, 34), 1)  # NetworkType = WiFi (1)
    writer.put((profile, 64), ssid)
    writer.put((profile, 65), 2)  # WiFiMode = Managed (2)
    writer.put((profile, 66), 1)  # WiFiRole = Station (1)
    writer.put((profile, 67), 4)  # WiFiSecurityType = WPA2Personal (4)
    writer.put((profile, 68), password_bytes)
    writer.endContainer()
    return bytes(writer.encoding)


def build_register_service_pair_account(
    service_id: int,
    account_id: bytes,
    service_config: bytes,
    pairing_token: bytes,
    pairing_init: bytes = b"",
) -> bytes:
    """Encode OpenWeave ServiceProvisioning RegisterServicePairAccount (profile 0x0F, msg 1)."""
    if not 0 < service_id < (1 << 64):
        raise ValueError("Expected a nonzero 64-bit service ID")
    fields = (account_id, service_config, pairing_token, pairing_init)
    if not all(fields[:3]) or any(len(v) > 0xFFFF for v in fields):
        raise ValueError("Incomplete or oversized service registration fields")
    if account_id == b"DUMMY-ACCOUNT-ID" or pairing_token == b"dummy-pairing-token":
        raise ValueError("Refusing to enroll with OpenWeave demo placeholder credentials")
    if not service_config.startswith(b"\xd5"):
        raise ValueError("service-config must be raw Weave TLV (starting with 0xd5)")
    return struct.pack("<HHHHQ", *(len(f) for f in fields), service_id) + b"".join(fields)


def parse_add_network_complete(raw: bytes) -> int:
    if len(raw) != 4:
        raise ExchangeError(f"AddNetworkComplete must be 4 bytes (got {len(raw)})")
    return int.from_bytes(raw, "little")


def parse_get_networks(raw: bytes) -> list[dict[str, int]]:
    if not raw:
        raise ExchangeError("Empty GetNetworks response")
    expected_count = raw[0]
    try:
        decoded = TLVReader(raw[1:]).get()
    except (ValueError, struct.error) as exc:
        raise ExchangeError("Malformed GetNetworks TLV") from exc
    networks = decoded.get("Any")
    if not isinstance(networks, list) or len(networks) != expected_count:
        raise ExchangeError("GetNetworks count does not match TLV array length")
    result: list[dict[str, int]] = []
    for network in networks:
        if not isinstance(network, dict):
            raise ExchangeError("Invalid network entry")
        network_id = network.get((3, 33), network.get((196608, 33)))
        network_type = network.get((3, 34), network.get((196608, 34)))
        if not isinstance(network_id, int) or not isinstance(network_type, int):
            raise ExchangeError(f"Network entry missing ID or type: {list(network.keys())}")
        result.append({"network_id": network_id, "network_type": network_type})
    return result


def parse_identify_fabric_id(raw: bytes) -> int:
    """Extract the 64-bit Fabric ID (tag 11) from an IdentifyResponse envelope."""
    offset = 0

    def take(length: int) -> bytes:
        nonlocal offset
        if offset + length > len(raw):
            raise ExchangeError("Truncated Identify response")
        val = raw[offset : offset + length]
        offset += length
        return val

    if take(7) != bytes.fromhex("d500000e000100"):
        raise ExchangeError("Unexpected Identify response envelope")
    fabric_id = 0
    while True:
        control = take(1)[0]
        if control == 0x18:
            if offset != len(raw):
                raise ExchangeError("Trailing data in Identify response")
            return fabric_id
        if 0x24 <= control <= 0x27:
            tag = take(1)[0]
            value = int.from_bytes(take(1 << (control - 0x24)), "little")
            if tag == 11:
                fabric_id = value
        elif control in (0x28, 0x29):
            take(1)
        elif control in (0x2C, 0x30, 0x31):
            take(1)
            length = take(1)[0]
            take(length)
        else:
            raise ExchangeError(f"Unsupported Identify TLV control 0x{control:02x}")


class WeaveSession:
    """Weave v1 message framer + PASE Config-1 authenticated encryption state."""

    def __init__(self, local_node: int, peer_node: int, session_key_id: int = 0x2001):
        self.local_node = local_node
        self.peer_node = peer_node
        self.session_key_id = session_key_id
        self.data_key: bytes | None = None
        self.integrity_key: bytes | None = None
        self.msg_id = 100
        self.exch_id = 0x1000

    def next_mid(self) -> int:
        self.msg_id += 1
        return self.msg_id

    def next_eid(self) -> int:
        self.exch_id += 1
        return self.exch_id

    def encode_plain(self, profile: int, message_type: int, payload: bytes, eid: int | None = None) -> bytes:
        if eid is None:
            eid = self.next_eid()
        header = struct.pack("<HIQQ", 0x1300, self.next_mid(), self.local_node, self.peer_node)
        exchange = struct.pack("<BBHI", 0x11, message_type, eid, profile)
        return header + exchange + payload

    def encode_encrypted(self, profile: int, message_type: int, payload: bytes, eid: int | None = None) -> bytes:
        if self.data_key is None or self.integrity_key is None:
            raise AuthenticationError("Session keys are not established")
        if eid is None:
            eid = self.next_eid()
        msg_id = self.next_mid()
        header = struct.pack("<HIQQH", 0x1310, msg_id, self.local_node, self.peer_node, self.session_key_id)
        inner = struct.pack("<BBHI", 0x11, message_type, eid, profile) + payload
        mac_input = struct.pack("<QQ", self.local_node, self.peer_node) + inner
        mic = hmac.new(self.integrity_key, mac_input, hashlib.sha1).digest()
        return header + weave_aes128_ctr(self.data_key, self.local_node, msg_id, inner + mic)

    def decode(self, raw: bytes) -> dict[str, Any]:
        try:
            header_field, msg_id = struct.unpack_from("<HI", raw, 0)
            version = (header_field >> 12) & 0xF
            encryption = (header_field >> 4) & 0xF
            offset = 6
            src = self.peer_node
            dst = self.local_node
            if header_field & 0x0200:
                src = struct.unpack_from("<Q", raw, offset)[0]
                offset += 8
            if header_field & 0x0100:
                dst = struct.unpack_from("<Q", raw, offset)[0]
                offset += 8
            key_id = 0
            if encryption:
                key_id = struct.unpack_from("<H", raw, offset)[0]
                offset += 2
            rest = raw[offset:]
            mic_ok = False
            if encryption == 1:
                if len(rest) < 28 or self.data_key is None or self.integrity_key is None:
                    raise AuthenticationError("Encrypted response truncated or keys unavailable")
                plaintext = weave_aes128_ctr(self.data_key, src, msg_id, rest)
                inner, received_mic = plaintext[:-20], plaintext[-20:]
                mac_input = struct.pack("<QQ", src, dst) + inner
                expected_mic = hmac.new(self.integrity_key, mac_input, hashlib.sha1).digest()
                mic_ok = hmac.compare_digest(received_mic, expected_mic)
            elif encryption == 0:
                inner = rest
            else:
                raise AuthenticationError(f"Unsupported encryption type {encryption}")
            _evf, message_type, eid, profile = struct.unpack_from("<BBHI", inner, 0)
            return {
                "ver": version,
                "enc": encryption,
                "key_id": key_id,
                "mid": msg_id,
                "src": src,
                "dst": dst,
                "prof": profile,
                "mtype": message_type,
                "eid": eid,
                "body": inner[8:],
                "mic_ok": mic_ok,
            }
        except (struct.error, IndexError) as exc:
            raise ExchangeError("Malformed Weave message") from exc

    def decode_pase(self, raw: bytes, expected_eid: int, expected_types: tuple[int, ...]) -> dict[str, Any]:
        decoded = self.decode(raw)
        if decoded["enc"] != 0:
            raise AuthenticationError("PASE negotiation must use plaintext frames")
        if decoded["src"] != self.peer_node or decoded["dst"] != self.local_node:
            raise AuthenticationError("PASE response peer identity mismatch")
        if decoded["eid"] != expected_eid:
            raise ExchangeError("PASE response exchange mismatch")
        if decoded["prof"] != 0x00000004 or decoded["mtype"] not in expected_types:
            raise ExchangeError("Unexpected PASE response profile or message type")
        return decoded

    def decode_authenticated(self, raw: bytes, expected_eid: int) -> dict[str, Any]:
        decoded = self.decode(raw)
        if decoded["enc"] != 1 or decoded["key_id"] != self.session_key_id or not decoded["mic_ok"]:
            raise AuthenticationError("Response lacks a valid authenticated session MIC")
        if decoded["src"] != self.peer_node or decoded["dst"] != self.local_node:
            raise AuthenticationError("Response peer identity mismatch")
        if decoded["eid"] != expected_eid:
            raise ExchangeError(f"Expected exchange 0x{expected_eid:04x}, got 0x{decoded['eid']:04x}")
        return decoded


class WoBleFramer:
    """WoBLE (BTP) central-side engine: fragmentation, reassembly, sequence numbers, acks and windows.

    Mirrors OpenWeave src/ble/WoBle.cpp + BLEEndPoint.cpp (central role):
      - The peripheral's capabilities-response indication is its packet seq 0 and must be acked;
        the peripheral closes the connection if no ack arrives within 15 s.
      - Every packet (stand-alone acks included) carries a sequence number, uses one slot of the
        receiver's window, and is eventually acknowledged.
      - A pending ack is piggybacked on any outgoing packet; otherwise a stand-alone ack is sent
        immediately when our receive window drops to <= 1 slot, or after a short timer.
      - Data may be sent only while the peer's window is > 1, or == 1 with an ack to piggyback.
    """

    F_START, F_CONT, F_END, F_ACK = 0x01, 0x02, 0x04, 0x08

    def __init__(self, max_frag: int = 120):
        self.max_frag = max_frag
        self.ready = False
        self.window = 3
        self.remote_win = 3
        self.local_win = 3
        self.tx_seq = 0
        self.newest_sent: int | None = None
        self.rx_last_seq = 0
        self.has_unacked_rx = False
        self.rx_buf = bytearray()
        self.rx_expected = 0

    # -- receive ----------------------------------------------------------------------------

    def _on_ack(self, ack: int) -> None:
        if self.newest_sent is None:
            return
        unacked = (self.newest_sent - ack) & 0xFF
        self.remote_win = max(0, self.window - unacked)

    def handle_rx_packet(self, val: bytes) -> tuple[str, bytes | None, bool]:
        """Process a C2 indication.

        Returns `(event, payload, needs_immediate_ack)` where `event` is one of:
          - `"ready"`   : WoBLE handshake complete (its ack is now pending)
          - `"frame"`   : Complete reassembled Weave frame in `payload`
          - `"frag"`    : Intermediate fragment received
          - `"ack"`     : stand-alone ack (or ignorable packet) processed
        `needs_immediate_ack` is True when our receive window is nearly closed.
        """
        if not val:
            return ("ack", None, False)
        if not self.ready:
            if len(val) == 6 and val[0] == 0x6E and val[1] == 0x6C:
                frag_size = struct.unpack_from("<H", val, 3)[0]
                if frag_size:
                    self.max_frag = min(self.max_frag, frag_size)
                self.window = max(val[5], 1)
                self.remote_win = self.window
                self.local_win = self.window - 1  # the handshake indication used one slot
                self.rx_last_seq = 0  # ...and is the peripheral's seq 0, which we owe an ack for
                self.has_unacked_rx = True
                self.ready = True
                return ("ready", val, False)
            return ("ack", None, False)

        flags = val[0]
        idx = 1
        if flags & self.F_ACK:
            if idx >= len(val):
                return ("ack", None, False)
            self._on_ack(val[idx])
            idx += 1
        if idx >= len(val):
            return ("ack", None, False)
        self.rx_last_seq = val[idx]
        idx += 1
        self.has_unacked_rx = True
        self.local_win -= 1
        needs_ack = self.local_win <= 1

        if not flags & (self.F_START | self.F_CONT | self.F_END):
            return ("ack", None, needs_ack)

        if flags & self.F_START:
            if idx + 2 > len(val):
                return ("frag", None, needs_ack)
            self.rx_expected = struct.unpack_from("<H", val, idx)[0]
            idx += 2
            self.rx_buf = bytearray()
        self.rx_buf.extend(val[idx:])

        if not flags & self.F_END:
            return ("frag", None, needs_ack)

        # BTP payload = Weave message prefixed with its own 16-bit length (EncodeMessageWithLength).
        if len(self.rx_buf) >= 2:
            wlen = struct.unpack_from("<H", self.rx_buf, 0)[0]
            payload = bytes(self.rx_buf[2 : 2 + wlen])
        else:
            payload = bytes(self.rx_buf)
        return ("frame", payload, needs_ack)

    # -- send -------------------------------------------------------------------------------

    def can_send_data(self) -> bool:
        return self.remote_win > 1 or (self.remote_win == 1 and self.has_unacked_rx)

    def can_send_ack(self) -> bool:
        return self.has_unacked_rx and self.remote_win > 0

    def build_packet(self, flags: int, body: bytes = b"") -> tuple[int, bytes]:
        """Header + body; piggybacks a pending ack. Updates seq numbers and windows."""
        hdr = bytearray([flags])
        if self.has_unacked_rx:
            hdr[0] |= self.F_ACK
            hdr.append(self.rx_last_seq)
            self.has_unacked_rx = False
            self.local_win = self.window
        seq = self.tx_seq
        hdr.append(seq)
        self.tx_seq = (seq + 1) & 0xFF
        self.newest_sent = seq
        self.remote_win -= 1
        return seq, bytes(hdr) + body

    def build_standalone_ack(self) -> tuple[int, bytes]:
        return self.build_packet(0)

    def fragments(self, raw_weave: bytes) -> list[tuple[int, bytes]]:
        """Split a Weave message into (flags, body) pairs; header bytes are added at send time.

        Sizes reserve room for a piggybacked ack, so a fragment never exceeds max_frag.
        """
        msg = struct.pack("<H", len(raw_weave)) + raw_weave
        out: list[tuple[int, bytes]] = []
        offset = 0
        while offset < len(msg):
            first = offset == 0
            room = self.max_frag - (5 if first else 3)  # flags + ack + seq (+ 2-byte length on first)
            chunk = msg[offset : offset + room]
            offset += len(chunk)
            flags = self.F_START if first else self.F_CONT
            if offset >= len(msg):
                flags |= self.F_END
            body = (struct.pack("<H", len(msg)) + chunk) if first else chunk
            out.append((flags, body))
        return out

    def encode_weave_frame(self, raw_weave: bytes) -> list[tuple[int, bytes]]:
        """All packets for a message at once, ignoring windows (used by tests)."""
        return [self.build_packet(flags, body) for flags, body in self.fragments(raw_weave)]


class BleakWoBleTransport:
    """Async cross-platform WoBLE transport using `bleak` (Linux BlueZ + macOS CoreBluetooth)."""

    ACK_DELAY_S = 0.25  # OpenWeave uses 2.5 s; acking sooner only reopens the Guard's window faster.
    SEND_STALL_S = 15.0

    def __init__(self, address: str):
        self.address = address
        self.framer = WoBleFramer()
        self.client: Any = None
        self.debug = bool(__import__("os").environ.get("NSR_BLE_DEBUG"))
        self._ready_ev = asyncio.Event()
        self._rx_ev = asyncio.Event()
        self._rx_queue: asyncio.Queue[bytes | None] = asyncio.Queue()
        self._gatt_lock = asyncio.Lock()  # one GATT write in flight; keeps seq order == write order
        self._send_lock = asyncio.Lock()  # one outbound Weave message at a time
        self._ack_task: asyncio.Task | None = None
        self._disconnected = False

    def _log(self, msg: str) -> None:
        if self.debug:
            print(f"  [ble] {msg}", file=sys.stderr, flush=True)

    async def __aenter__(self) -> "BleakWoBleTransport":
        try:
            from bleak import BleakClient  # type: ignore
        except ImportError as exc:
            raise ProvisionError("Missing `bleak` package. Install it with: pip install bleak") from exc

        self.client = BleakClient(self.address, timeout=20.0, disconnected_callback=self._on_disconnect)
        await self.client.__aenter__()
        # The Guard creates its WoBLE endpoint when the capabilities request arrives on C1;
        # subscribing to C2 first makes it drop the connection (seen on macOS CoreBluetooth).
        self._log(f"tx handshake {WOBLE_HANDSHAKE_REQ.hex()}")
        await self.client.write_gatt_char(WOBLE_C1_UUID, WOBLE_HANDSHAKE_REQ, response=True)
        await self.client.start_notify(WOBLE_C2_UUID, self._on_c2_notify)
        try:
            await asyncio.wait_for(self._ready_ev.wait(), timeout=15.0)
        except asyncio.TimeoutError as exc:
            raise ProvisionError("Timed out waiting for Nest Guard WoBLE handshake response") from exc
        self._log(f"handshake done: window={self.framer.window} max_frag={self.framer.max_frag}")
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if self._ack_task is not None:
            self._ack_task.cancel()
        if self.client is not None:
            try:
                await self.client.__aexit__(exc_type, exc, tb)
            except Exception:
                pass

    def _on_disconnect(self, _client: Any) -> None:
        self._disconnected = True
        self._log("Guard disconnected")
        self._rx_queue.put_nowait(None)
        self._rx_ev.set()

    def _on_c2_notify(self, _sender: Any, data: bytearray) -> None:
        raw = bytes(data)
        ev, payload, needs_ack = self.framer.handle_rx_packet(raw)
        self._log(f"rx {raw.hex()} -> {ev} remote_win={self.framer.remote_win} local_win={self.framer.local_win}")
        if ev == "ready":
            self._ready_ev.set()
        elif ev == "frame" and payload is not None:
            self._rx_queue.put_nowait(payload)
        self._rx_ev.set()
        if self.framer.has_unacked_rx:
            if needs_ack:
                asyncio.get_running_loop().create_task(self._send_ack())
            elif self._ack_task is None or self._ack_task.done():
                self._ack_task = asyncio.get_running_loop().create_task(self._delayed_ack())

    async def _write(self, pkt: bytes) -> None:
        self._log(f"tx {pkt.hex()} remote_win={self.framer.remote_win}")
        await self.client.write_gatt_char(WOBLE_C1_UUID, pkt, response=True)

    async def _send_ack(self) -> None:
        async with self._gatt_lock:
            if self.framer.can_send_ack() and not self._disconnected:
                _seq, pkt = self.framer.build_standalone_ack()
                try:
                    await self._write(pkt)
                except Exception as exc:  # link dropped/closing; nothing to ack any more
                    self._log(f"ack not sent: {exc}")

    async def _delayed_ack(self) -> None:
        await asyncio.sleep(self.ACK_DELAY_S)
        await self._send_ack()

    async def _send_data(self, flags: int, body: bytes) -> bool:
        async with self._gatt_lock:
            if not self.framer.can_send_data():
                return False
            _seq, pkt = self.framer.build_packet(flags, body)
            await self._write(pkt)
            return True

    async def send_frame(self, raw_weave: bytes) -> None:
        loop = asyncio.get_running_loop()
        async with self._send_lock:
            for flags, body in self.framer.fragments(raw_weave):
                deadline = loop.time() + self.SEND_STALL_S
                while True:
                    if self._disconnected:
                        raise ProvisionError("Nest Guard closed the Bluetooth connection")
                    self._rx_ev.clear()
                    if await self._send_data(flags, body):
                        break
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        raise ProvisionError("WoBLE send stalled: Nest Guard stopped acknowledging packets")
                    try:
                        await asyncio.wait_for(self._rx_ev.wait(), timeout=remaining)
                    except asyncio.TimeoutError:
                        pass

    async def wait_rx(self, timeout: float = 15.0) -> bytes:
        try:
            frame = await asyncio.wait_for(self._rx_queue.get(), timeout=timeout)
        except asyncio.TimeoutError as exc:
            raise ProvisionError("Timed out waiting for Weave response over BLE") from exc
        if frame is None:
            raise ProvisionError("Nest Guard closed the Bluetooth connection")
        return frame


async def scan_for_guards(timeout: float = 10.0) -> list[dict[str, Any]]:
    """Scan BLE for Nest Guard devices advertising Weave 0xFEAF service data."""
    try:
        from bleak import BleakScanner  # type: ignore
    except ImportError as exc:
        raise ProvisionError("Missing `bleak` package. Install it with: pip install bleak") from exc

    found: dict[str, dict[str, Any]] = {}

    def _callback(device: Any, adv: Any) -> None:
        svc_data = getattr(adv, "service_data", None) or {}
        raw = svc_data.get(WOBLE_SERVICE_UUID) or svc_data.get("feaf") or svc_data.get("FEAF")
        if not raw:
            return
        info = parse_feaf_guard_info(bytes(raw))
        if not info:
            return
        found[device.address] = {
            **info,
            "address": device.address,
            "name": device.name or getattr(adv, "local_name", None) or "",
            "rssi": getattr(adv, "rssi", None),
        }

    scanner = BleakScanner(detection_callback=_callback)
    await scanner.start()
    try:
        await asyncio.sleep(timeout)
    finally:
        await scanner.stop()
    return sorted(found.values(), key=lambda d: (d.get("rssi") is None, -(d.get("rssi") or -999)))


async def establish_pase(transport: BleakWoBleTransport, peer_node: int, entry_key: str) -> WeaveSession:
    code = entry_key.strip().upper().encode("ascii")
    if len(code) != 6 or not code.isalnum():
        raise AuthenticationError("Entry Key must be exactly 6 alphanumeric characters")

    local_node = 0x0000000000000099
    session_key_id = 0x2001
    protocol_config = 0x235A0001
    session = WeaveSession(local_node, peer_node, session_key_id)
    pase_eid = session.next_eid()
    local_ctx = f"I,{local_node:016X},{peer_node:016X},{session_key_id:04X},1,1,T,{protocol_config:08X},00"
    peer_ctx = f"R,{peer_node:016X},{local_node:016X},{session_key_id:04X},1,1,T,{protocol_config:08X},00"

    def take(body: bytes, offset: int, length: int) -> tuple[bytes, int]:
        if length < 0 or offset + length > len(body):
            raise ExchangeError("Truncated PASE responder payload")
        return body[offset : offset + length], offset + length

    xa = secrets.randbelow(Q)
    xb = 1 + secrets.randbelow(Q - 1)
    gxa, gra, ba = jpake_gen_zkp(xa, G, local_ctx)
    gxb, grb, bb = jpake_gen_zkp(xb, G, local_ctx)
    control = session_key_id | (1 << 16) | (1 << 20) | 0x80000000
    sizes = 32 | (32 << 8) | (5 << 16)
    step1 = (
        struct.pack("<III", control, sizes, protocol_config)
        + bn_to_le_fixed(gxa, 128) + bn_to_le_fixed(gxb, 128)
        + bn_to_le_fixed(gra, 128) + bn_to_le_fixed(ba, 20)
        + bn_to_le_fixed(grb, 128) + bn_to_le_fixed(bb, 20)
    )
    await transport.send_frame(session.encode_plain(0x00000004, 1, step1, eid=pase_eid))

    r1 = session.decode_pase(await transport.wait_rx(15.0), pase_eid, (2,))
    r2 = session.decode_pase(await transport.wait_rx(15.0), pase_eid, (3,))

    b1 = r1["body"]
    size1 = struct.unpack_from("<I", b1, 0)[0]
    gx_sz, gr_sz, zkp_sz = (size1 & 0xFF) * 4, ((size1 >> 8) & 0xFF) * 4, ((size1 >> 16) & 0xFF) * 4
    off = 4
    raw, off = take(b1, off, gx_sz); gxc = bn_from_le(raw)
    raw, off = take(b1, off, gx_sz); gxd = bn_from_le(raw)
    raw, off = take(b1, off, gr_sz); grc = bn_from_le(raw)
    raw, off = take(b1, off, zkp_sz); bc = bn_from_le(raw)
    raw, off = take(b1, off, gr_sz); grd = bn_from_le(raw)
    raw, off = take(b1, off, zkp_sz); bd = bn_from_le(raw)

    b2 = r2["body"]
    size2 = struct.unpack_from("<I", b2, 0)[0]
    gx2_sz, gr2_sz, zkp2_sz = (size2 & 0xFF) * 4, ((size2 >> 8) & 0xFF) * 4, ((size2 >> 16) & 0xFF) * 4
    off = 4
    raw, off = take(b2, off, gx2_sz); x_resp = bn_from_le(raw)
    raw, off = take(b2, off, gr2_sz); gr_resp = bn_from_le(raw)
    raw, off = take(b2, off, zkp2_sz); b_resp = bn_from_le(raw)

    v1 = jpake_verify_zkp(gxc, grc, bc, G, peer_ctx)
    v2 = jpake_verify_zkp(gxd, grd, bd, G, peer_ctx)
    v3 = jpake_verify_zkp(x_resp, gr_resp, b_resp, (gxc * gxa * gxb) % P, peer_ctx)
    if not (v1 and v2 and v3):
        raise AuthenticationError("PASE ZKP verification failed (check Entry Key)")

    secret = int.from_bytes(code, "big")
    shared = pow((x_resp * pow(pow(gxd, xb, P), Q - secret, P)) % P, xb, P)
    x_init, gr_init, b_init = jpake_gen_zkp((xb * secret) % Q, (gxa * gxc * gxd) % P, local_ctx)
    salt = bignum_sha1(gr_init) + bignum_sha1(gr_resp)
    km = hkdf_sha1(salt, weave_bn_hash_bytes(shared), 56)
    session.data_key = km[:16]
    session.integrity_key = km[16:36]
    conf_key = km[36:56]
    resp_conf = hashlib.sha1(conf_key).digest()
    init_conf = hashlib.sha1(resp_conf).digest()

    step2 = (
        struct.pack("<I", 32 | (32 << 8) | (5 << 16) | (5 << 24))
        + bn_to_le_fixed(x_init, 128) + bn_to_le_fixed(gr_init, 128)
        + bn_to_le_fixed(b_init, 20) + init_conf
    )
    await transport.send_frame(session.encode_plain(0x00000004, 4, step2, eid=pase_eid))
    r3 = session.decode_pase(await transport.wait_rx(15.0), pase_eid, (5,))
    if not hmac.compare_digest(r3["body"], resp_conf):
        raise AuthenticationError("PASE key confirmation failed (wrong 6-char Entry Key?)")
    return session


_EXPECTED_RESPONSES = {
    "Echo": (0x00000001, (2,)),
    "Identify": (0x0000000E, (2,)),
    "GetNetworks": (0x00000003, (12,)),
    "AddNetworkV2": (0x00000003, (4,)),
}


async def execute_request(transport: BleakWoBleTransport, session: WeaveSession, req: Request) -> dict[str, Any]:
    eid = session.next_eid()
    await transport.send_frame(session.encode_encrypted(req.profile, req.message_type, req.payload, eid=eid))
    timeout = 60.0 if req.name == "RegisterServicePairAccount" else (45.0 if req.name == "TestConnectivity" else 15.0)
    decoded = session.decode_authenticated(await transport.wait_rx(timeout), eid)
    if decoded["prof"] == 0 and decoded["mtype"] == 1:
        if len(decoded["body"]) < 6:
            raise ExchangeError("Truncated StatusReport")
        profile, code = struct.unpack_from("<IH", decoded["body"], 0)
        if (profile, code) != (0, 0):
            raise StatusReportError(profile, code)
        return decoded
    exp_prof, exp_types = _EXPECTED_RESPONSES.get(req.name, (None, ()))
    if decoded["prof"] != exp_prof or decoded["mtype"] not in exp_types:
        raise ExchangeError(f"Unexpected response to {req.name}: prof=0x{decoded['prof']:08x} type={decoded['mtype']}")
    return decoded


async def run_flow(args: argparse.Namespace) -> int:
    if args.scan or not args.address:
        print(f"Scanning BLE for Nest Guard ({args.scan_seconds:.0f}s) — press Guard's button if it is asleep...")
        guards = await scan_for_guards(timeout=args.scan_seconds)
        if not guards:
            print("No Nest Guard found over BLE. Make sure Guard is plugged in and nearby, then try again.", file=sys.stderr)
            return 1
        for i, g in enumerate(guards, 1):
            print(
                f"  [{i}] address={g['address']}  node_id={g['node_id_hex']}  "
                f"name={g['name']!r}  rssi={g['rssi']}  flags={g['status_flags']}"
            )
        if args.scan:
            return 0
        chosen = guards[0]
        address = chosen["address"]
        peer_node = int(args.node_id, 16) if args.node_id else chosen["node_id"]
    else:
        address = args.address
        if not args.node_id:
            print("--node-id is required when specifying --address directly", file=sys.stderr)
            return 2
        peer_node = int(args.node_id, 16)

    entry_key = getpass.getpass("Enter Nest Guard 6-character Entry Key (printed on bottom): ").strip().upper()
    print(f"Connecting over BLE to {address} (node {peer_node:016x})...")

    # Ask for Wi-Fi details before connecting: the Guard drops an idle BLE link while you type.
    wifi_creds = None
    if not args.status and not args.skip_wifi and not args.register_service:
        wifi_creds = (args.ssid or input("Home Wi-Fi SSID (2.4 GHz or 5 GHz WPA2): ").strip(), getpass.getpass("Home Wi-Fi password: "))

    async with BleakWoBleTransport(address) as transport:
        print("WoBLE connected. Authenticating PASE...")
        session = await establish_pase(transport, peer_node, entry_key)
        print("PASE authenticated!")

        await execute_request(transport, session, Request("Echo", 0x00000001, 1, b"hello"))
        ident = await execute_request(transport, session, Request("Identify", 0x0000000E, 1, IDENTIFY_ANY))
        fabric_id = parse_identify_fabric_id(ident["body"])
        nets_resp = await execute_request(transport, session, Request("GetNetworks", 0x00000003, 11, b"\x00"))
        networks = parse_get_networks(nets_resp["body"])
        print(f"Current Fabric ID : {fabric_id:016x}" + (" (none — factory reset)" if fabric_id == 0 else ""))
        print(f"Saved networks    : {networks}")

        if args.status:
            return 0

        if fabric_id == 0:
            print("Creating local Weave Fabric on factory-reset Nest Guard...")
            await execute_request(transport, session, Request("CreateFabric", 0x00000005, 1, b""))
            ident2 = await execute_request(transport, session, Request("Identify", 0x0000000E, 1, IDENTIFY_ANY))
            fabric_id = parse_identify_fabric_id(ident2["body"])
            print(f"Created Fabric ID : {fabric_id:016x}")

        if not args.skip_wifi and not args.register_service:
            ssid, wifi_pass = wifi_creds
            print(f"Provisioning Wi-Fi '{ssid}'...")
            add_resp = await execute_request(
                transport, session, Request("AddNetworkV2", 0x00000003, 14, build_wifi_network_info(ssid, wifi_pass))
            )
            net_id = parse_add_network_complete(add_resp["body"])
            print(f"Added Wi-Fi network ID={net_id}. Enabling & testing connectivity (up to 45s)...")
            net_id_le = struct.pack("<I", net_id)
            await execute_request(transport, session, Request("EnableNetwork", 0x00000003, 7, net_id_le))
            await execute_request(transport, session, Request("TestConnectivity", 0x00000003, 9, net_id_le))
            print("Wi-Fi connected successfully!")

        if args.register_service:
            if not args.service_config or not args.pairing_token:
                raise ProvisionError("--register-service requires --service-config and --pairing-token")
            sc_bytes = Path(args.service_config).read_bytes()
            tok_path = Path(args.pairing_token)
            tok_bytes = tok_path.read_text(encoding="utf-8").strip().encode("utf-8") if tok_path.exists() else args.pairing_token.strip().encode("utf-8")
            svc_id = int(args.service_id, 16)
            acct_bytes = args.account_id.strip().encode("utf-8")
            payload = build_register_service_pair_account(svc_id, acct_bytes, sc_bytes, tok_bytes)
            print("Sending RegisterServicePairAccount over BLE (waiting up to 60s for Guard to contact your server)...")
            await execute_request(transport, session, Request("RegisterServicePairAccount", 0x0000000F, 1, payload))
            print("Service registration succeeded! Nest Guard will now connect outbound to your server.")

    print("\n============================================================")
    print(" Nest Guard BLE provisioning complete!")
    print(f"   NSR_GUARD_NODE_ID={peer_node:016x}")
    print(f"   NSR_FABRIC_ID={fabric_id:016x}")
    if not args.register_service:
        print(" Next: node dist/tools/enroll.js --guard-ip <its IP> --guard <node id> ... (see README).")
    print("============================================================")
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--scan", action="store_true", help="Only scan BLE and print discovered Nest Guard(s)")
    p.add_argument("--status", action="store_true", help="Read-only PASE check (prints Fabric ID & saved networks)")
    p.add_argument("--skip-wifi", action="store_true", help="Only create Fabric (skip Wi-Fi provisioning)")
    p.add_argument("--register-service", action="store_true", help="Enroll Guard to a local or remote VPS server over BLE (RegisterServicePairAccount)")
    p.add_argument("--service-config", help="Path to service-config.weave generated by your server")
    p.add_argument("--pairing-token", help="Path to one-time pairing token file (or token string) issued by enrollment.py")
    p.add_argument("--account-id", default="my-home", help="Account label matching enrollment.py (default: my-home)")
    p.add_argument("--service-id", default="18b4300100000001", help="64-bit hex Weave Service ID (default: 18b4300100000001)")
    p.add_argument("--address", help="BLE peripheral address/UUID (auto-scanned if omitted)")
    p.add_argument("--node-id", help="16-hex Nest Guard Node ID (auto-read from 0xFEAF if omitted)")
    p.add_argument("--ssid", help="Wi-Fi SSID (prompted interactively if omitted)")
    p.add_argument("--scan-seconds", type=float, default=10.0, help="BLE scan duration in seconds (default: 10)")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        return asyncio.run(run_flow(args))
    except KeyboardInterrupt:
        return 130
    except ProvisionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
