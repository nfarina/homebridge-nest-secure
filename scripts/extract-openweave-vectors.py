#!/usr/bin/env python3
"""Extract byte-array/uint32 constants from OpenWeave test sources into JSON test vectors.

Usage: python3 -I scripts/extract-openweave-vectors.py <openweave src/test-apps> > test/fixtures/openweave-appkeys.json
"""
import json
import re
import sys
from pathlib import Path

src = Path(sys.argv[1])
text = (src / "TestGroupKeyStore.cpp").read_text() + "\n" + (src / "TestPasscodeEnc.cpp").read_text()
out = {}
for m in re.finditer(r"const\s+uint(8|32)_t\s+(s\w+)\s*(\[\s*\])?\s*=\s*(\{[^}]*\}|[^;]+);", text):
    width, name, is_array, value = m.groups()
    value = re.sub(r"//[^\n]*", "", value)
    if is_array:
        nums = [int(x, 0) for x in re.findall(r"0x[0-9A-Fa-f]+|\b\d+\b", value)]
        if width == "8":
            out[name] = bytes(nums).hex()
    else:
        expr = value.strip()
        if re.fullmatch(r"0x[0-9A-Fa-f]+|\d+", expr):
            out[name] = int(expr, 0)
        else:
            out[name] = expr  # symbolic (resolved by hand in tests)
json.dump(out, sys.stdout, indent=1, sort_keys=True)
sys.stdout.write("\n")
