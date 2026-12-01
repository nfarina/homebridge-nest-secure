#!/usr/bin/env python3
# Derived from nest-secure-resurrection (https://github.com/osahum/nest-secure-resurrection), Apache License 2.0.
"""Cross-platform OpenWeave PASE Config-1 (MODP-1024 J-PAKE) & Weave AES-128-CTR primitives.

Works on both Linux and macOS with zero external C dependencies.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct

# === OpenWeave PASE Config 1 (MODP-1024 J-PAKE) Domain Parameters ===
P = int(
    "E0A67598CD1B763BC98C8ABB333E5DDA0CD3AA0E5E1FB5BA8A7B4EABC10BA338"
    "FAE06DD4B90FDA70D7CF0CB0C638BE3341BEC0AF8A7330A3307DED2299A0EE60"
    "6DF035177A239C34A912C202AA5F83B9C4A7CF0235B5316BFC6EFB9A24841125"
    "8B30B839AF172440F32563056CB67A861158DDD90E6A894C72A5BBEF9E286C6B",
    16,
)
Q = int("E950511EAB424B9A19A2AEB4E159B7844C589C4F", 16)
G = int(
    "D29D5121B0423C2769AB21843E5A3240FF19CACC792264E3BB6BE4F78EDD1B15"
    "C4DFF7F1D905431F0AB16790E1F773B5CE01C804E509066A9919F5195F4ABC58"
    "189FD9FF987389CB5BEDF21B4DAB4F8B76A055FFE2770988FE2EC2DE11AD9221"
    "9F0B351869AC24DA3D7BA87011A701CE8EE7BFE49486ED4527B7186CA4610A75",
    16,
)

# === Cross-platform pure-Python AES-128 ECB (FIPS-197) for Weave AES-128-CTR ===
_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _expand_key_128(key16: bytes) -> list[list[int]]:
    if len(key16) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    w = [list(key16[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[(i // 4) - 1], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return [[w[r * 4 + c][row] for c in range(4) for row in range(4)] for r in range(11)]


def aes128_ecb_block(key16: bytes, block16: bytes) -> bytes:
    """Encrypt a single 16-byte block with AES-128-ECB (FIPS-197)."""
    if len(block16) != 16:
        raise ValueError("AES block must be 16 bytes")
    rkeys = _expand_key_128(key16)
    s = [block16[i] ^ rkeys[0][i] for i in range(16)]
    for rnd in range(1, 11):
        # SubBytes + ShiftRows
        s = [
            _SBOX[s[0]], _SBOX[s[5]], _SBOX[s[10]], _SBOX[s[15]],
            _SBOX[s[4]], _SBOX[s[9]], _SBOX[s[14]], _SBOX[s[3]],
            _SBOX[s[8]], _SBOX[s[13]], _SBOX[s[2]], _SBOX[s[7]],
            _SBOX[s[12]], _SBOX[s[1]], _SBOX[s[6]], _SBOX[s[11]],
        ]
        # MixColumns (skipped on final round)
        if rnd < 10:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[c] = a0 ^ t ^ _xtime(a0 ^ a1)
                s[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                s[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                s[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
        rk = rkeys[rnd]
        s = [s[i] ^ rk[i] for i in range(16)]
    return bytes(s)


def weave_aes128_ctr(key16: bytes, src_node: int, msg_id: int, data: bytes) -> bytes:
    """Weave v1 AES-128-CTR: counter = BE(src_node:64) | BE(msg_id:32) | BE(block_idx:32)."""
    out = bytearray(len(data))
    blk_idx = 0
    for off in range(0, len(data), 16):
        ctr = struct.pack(">QII", src_node, msg_id, blk_idx)
        ks = aes128_ecb_block(key16, ctr)
        chunk = data[off : off + 16]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ ks[i]
        blk_idx += 1
    return bytes(out)


# === BIGNUM / OpenSSL J-PAKE helpers ===
def bn_to_be(n: int) -> bytes:
    if n == 0:
        return b""
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def bn_to_le_fixed(n: int, size: int) -> bytes:
    return n.to_bytes(size, "little")


def bn_from_le(b: bytes) -> int:
    return int.from_bytes(b, "little")


def weave_bn_hash_bytes(n: int) -> bytes:
    if n == 0:
        return b"\x00\x00"
    return b"\x00" + bn_to_be(n)


def bignum_sha1(n: int) -> bytes:
    return hashlib.sha1(weave_bn_hash_bytes(n)).digest()


def jpake_zkp_hash(zkpg: int, gr: int, gx: int, name: str) -> int:
    h = hashlib.sha1()
    for val in (bn_to_be(zkpg), bn_to_be(gr), bn_to_be(gx), name.encode("ascii")):
        h.update(struct.pack(">H", len(val)))
        h.update(val)
    return int.from_bytes(h.digest(), "big")


def jpake_gen_zkp(x: int, zkpg: int, name: str):
    gx = pow(zkpg, x, P)
    r = secrets.randbelow(Q)
    gr = pow(zkpg, r, P)
    h = jpake_zkp_hash(zkpg, gr, gx, name)
    b = (r - x * h) % Q
    return gx, gr, b


def jpake_verify_zkp(gx: int, gr: int, b: int, zkpg: int, peer_name: str) -> bool:
    if not (1 < gx < P and 0 < gr < P and 0 <= b < Q):
        return False
    if pow(gx, Q, P) != 1 or pow(gr, Q, P) != 1:
        return False
    h = jpake_zkp_hash(zkpg, gr, gx, peer_name)
    lhs = (pow(zkpg, b, P) * pow(gx, h % Q, P)) % P
    return lhs == gr


def hkdf_sha1(salt: bytes, ikm: bytes, length: int, info: bytes = b"") -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha1).digest()
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha1).digest()
        out += t
        counter += 1
    return out[:length]
