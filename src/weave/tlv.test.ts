import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { asBigInt, asNumber, decode, encode, field, tlv, type Tag, type TlvElement } from './tlv.js';

interface Spec {
  t: TlvElement['type'];
  tag: Tag;
  v: unknown;
}
interface Vector {
  name: string;
  implicitProfile: number | null;
  spec: Spec;
  hex: string;
}

// Vectors produced by the reference Python encoder (scripts/gen-tlv-vectors.py).
const vectors: Vector[] = JSON.parse(readFileSync(join(__dirname, '../../test/fixtures/tlv-vectors.json'), 'utf8'));

function build(spec: Spec): TlvElement {
  switch (spec.t) {
    case 'uint':
      return tlv.uint(spec.tag, BigInt(spec.v as string));
    case 'int':
      return tlv.int(spec.tag, BigInt(spec.v as string));
    case 'bool':
      return tlv.bool(spec.tag, spec.v as boolean);
    case 'null':
      return tlv.null(spec.tag);
    case 'utf8':
      return tlv.utf8(spec.tag, spec.v as string);
    case 'bytes':
      return tlv.bytes(spec.tag, Buffer.from(spec.v as string, 'hex'));
    case 'struct':
    case 'array':
    case 'path':
      return { tag: spec.tag, type: spec.t, value: (spec.v as Spec[]).map(build) };
    default:
      throw new Error(`unhandled spec type ${spec.t}`);
  }
}

/** Drop decode-only `width` so decoded trees compare equal to builder trees. */
function stripWidths(el: TlvElement): TlvElement {
  if (el.type === 'struct' || el.type === 'array' || el.type === 'path') {
    return { ...el, value: el.value.map(stripWidths) };
  }
  if (el.type === 'uint' || el.type === 'int') return { tag: el.tag, type: el.type, value: el.value, width: undefined };
  if (el.type === 'bytes') return { ...el, value: new Uint8Array(el.value) };
  return el;
}

for (const v of vectors) {
  const opts = v.implicitProfile === null ? {} : { implicitProfile: v.implicitProfile };

  test(`encode matches reference: ${v.name}`, () => {
    assert.equal(Buffer.from(encode(build(v.spec), opts)).toString('hex'), v.hex);
  });

  test(`decode matches reference: ${v.name}`, () => {
    const decoded = decode(Buffer.from(v.hex, 'hex'), opts);
    const expected = stripWidths(build(v.spec));
    assert.deepEqual(stripWidths(decoded), expected);
  });

  test(`decode→encode is byte-exact: ${v.name}`, () => {
    const bytes = Buffer.from(v.hex, 'hex');
    assert.equal(Buffer.from(encode(decode(bytes, opts), opts)).toString('hex'), v.hex);
  });
}

test('explicit width is preserved (OpenWeave sometimes writes fixed-size ints)', () => {
  const bytes = encode(tlv.struct(null, [tlv.uint(1, 5, 8)]));
  assert.equal(Buffer.from(bytes).toString('hex'), '152701050000000000000018');
  assert.equal(Buffer.from(encode(decode(bytes))).toString('hex'), '152701050000000000000018');
});

test('floats and doubles', () => {
  const el = tlv.struct(null, [tlv.float(1, 1.5), tlv.double(2, -0.1)]);
  const round = decode(encode(el));
  assert.equal(field(round, 1)?.value, 1.5);
  assert.equal(field(round, 2)?.value, -0.1);
});

test('accessors', () => {
  const el = decode(encode(tlv.struct(null, [tlv.uint(1, 0x18b4300000000001n), tlv.uint(2, 42)])));
  assert.equal(asBigInt(field(el, 1)), 0x18b4300000000001n);
  assert.equal(asNumber(field(el, 2)), 42);
  assert.throws(() => asNumber(field(el, 1)), RangeError);
  assert.equal(field(el, 3), undefined);
});

test('rejects malformed input', () => {
  assert.throws(() => decode(Buffer.from('1524', 'hex')), RangeError); // truncated tag
  assert.throws(() => decode(Buffer.from('152401', 'hex'))); // unterminated struct
  assert.throws(() => decode(Buffer.from('0407ff', 'hex'))); // trailing bytes → 2 elements, one invalid
  assert.throws(() => decode(Buffer.from('18', 'hex'))); // stray end-of-container
  assert.throws(() => encode(tlv.array(null, [tlv.uint(1, 1)]))); // tagged element in array
  assert.throws(() => encode(tlv.uint(null, 300, 1)), RangeError); // value does not fit width
});

test('fully qualified tags match OpenWeave byte order (real weave-tool certificate header)', () => {
  // First 7 bytes of a certificate written by OpenWeave's `weave` tool: struct, profile
  // 0x00000004 (Security) as vendor 0x0000 then profile number 0x0004, tag 1.
  const el = tlv.struct({ profile: 0x00000004, tag: 1 }, []);
  assert.equal(Buffer.from(encode(el)).toString('hex'), 'd5000004000100' + '18');
  const decoded = decode(Buffer.from('d500000400010018', 'hex'));
  assert.deepEqual(decoded.tag, { profile: 4, tag: 1 });
});
