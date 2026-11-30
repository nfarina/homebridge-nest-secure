#!/usr/bin/env python3
"""Generate TLV test vectors with the reference Python encoder from nest-secure-resurrection.

Usage: python3 -I scripts/gen-tlv-vectors.py ../nest-secure-resurrection/server/enrollment \
           > test/fixtures/tlv-vectors.json

NOTE: the reference encoder writes fully qualified profile ids as one LE32, but OpenWeave writes
vendor id (LE16) then profile number (LE16) (WeaveTLVWriter.cpp WriteElementHead). We fix up
those bytes here so the vectors match OpenWeave.

Each vector records a JSON description of the element (the shape the TS tests build
with `tlv.*`) and the hex bytes the Python TLVWriter produced for it.
"""

import json
import sys
from collections import OrderedDict

sys.path.insert(0, sys.argv[1])
from weave_tlv import TLVWriter  # noqa: E402

IMPLICIT = 0x235A0000  # an arbitrary implicit profile for the dictionary-key case

# Each case: (name, python_tag, python_value, json_spec)
# json_spec mirrors the TS builder: {"t": type, "tag": tag, "v": value or children}
def ctx(n):
    return n


def prof(p, n):
    return {"profile": p, "tag": n}


cases = []


import struct  # noqa: E402

FQ_PROFILES = (0x235A0E06,)


def openweave_fq(data: bytes) -> bytes:
    for p in FQ_PROFILES:
        data = data.replace(struct.pack("<L", p), struct.pack("<HH", p >> 16, p & 0xFFFF))
    return data


def add(name, pytag, pyval, spec, implicit=None):
    w = TLVWriter(implicitProfile=implicit)
    w.put(pytag, pyval)
    cases.append({"name": name, "implicitProfile": implicit, "spec": spec, "hex": openweave_fq(bytes(w.encoding)).hex()})


add("uint8", None, 7, {"t": "uint", "tag": None, "v": "7"})
add("uint16", None, 0x1234, {"t": "uint", "tag": None, "v": str(0x1234)})
add("uint32", None, 0x12345678, {"t": "uint", "tag": None, "v": str(0x12345678)})
add("uint64 node id", None, 0x18B4300000000001, {"t": "uint", "tag": None, "v": str(0x18B4300000000001)})
add("negative int8", None, -5, {"t": "int", "tag": None, "v": "-5"})
add("negative int16", None, -300, {"t": "int", "tag": None, "v": "-300"})
add("negative int64", None, -(2**40), {"t": "int", "tag": None, "v": str(-(2**40))})
add("bool true", None, True, {"t": "bool", "tag": None, "v": True})
add("bool false", None, False, {"t": "bool", "tag": None, "v": False})
add("null", None, None, {"t": "null", "tag": None, "v": None})
add("utf8", None, "nest-secure-local", {"t": "utf8", "tag": None, "v": "nest-secure-local"})
add("bytes", None, bytes(range(20)), {"t": "bytes", "tag": None, "v": bytes(range(20)).hex()})
add("long bytes (2-byte length)", None, bytes(300), {"t": "bytes", "tag": None, "v": bytes(300).hex()})

add(
    "struct with context tags",
    None,
    OrderedDict([(1, 0x18B4300000000001), (2, "home"), (3, True), (4, b"\x01\x02")]),
    {"t": "struct", "tag": None, "v": [
        {"t": "uint", "tag": 1, "v": str(0x18B4300000000001)},
        {"t": "utf8", "tag": 2, "v": "home"},
        {"t": "bool", "tag": 3, "v": True},
        {"t": "bytes", "tag": 4, "v": "0102"},
    ]},
)
add(
    "nested struct and array",
    None,
    OrderedDict([(1, [1, 2, 300]), (10, OrderedDict([(1, -1), (2, None)]))]),
    {"t": "struct", "tag": None, "v": [
        {"t": "array", "tag": 1, "v": [
            {"t": "uint", "tag": None, "v": "1"},
            {"t": "uint", "tag": None, "v": "2"},
            {"t": "uint", "tag": None, "v": "300"},
        ]},
        {"t": "struct", "tag": 10, "v": [
            {"t": "int", "tag": 1, "v": "-1"},
            {"t": "null", "tag": 2, "v": None},
        ]},
    ]},
)
add(
    "fully qualified profile tags",
    None,
    OrderedDict([((0x235A0E06, 1), 2), ((0x235A0E06, 70000), 3)]),
    {"t": "struct", "tag": None, "v": [
        {"t": "uint", "tag": prof(0x235A0E06, 1), "v": "2"},
        {"t": "uint", "tag": prof(0x235A0E06, 70000), "v": "3"},
    ]},
)
add(
    "common profile tags",
    None,
    OrderedDict([((0, 5), 1), ((0, 0x10000), 2)]),
    {"t": "struct", "tag": None, "v": [
        {"t": "uint", "tag": prof(0, 5), "v": "1"},
        {"t": "uint", "tag": prof(0, 0x10000), "v": "2"},
    ]},
)
add(
    "implicit profile tags (dictionary keys)",
    None,
    OrderedDict([((IMPLICIT, 1), "a"), ((IMPLICIT, 0x20000), "b")]),
    {"t": "struct", "tag": None, "v": [
        {"t": "utf8", "tag": prof(IMPLICIT, 1), "v": "a"},
        {"t": "utf8", "tag": prof(IMPLICIT, 0x20000), "v": "b"},
    ]},
    implicit=IMPLICIT,
)

json.dump(cases, sys.stdout, indent=2)
sys.stdout.write("\n")
