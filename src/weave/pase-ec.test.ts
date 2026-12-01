import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createECDH, randomBytes } from 'node:crypto';
import {
  _test,
  add,
  contextData,
  deriveSessionKeys,
  encPoint,
  G,
  genZkp,
  mul,
  N,
  neg,
  onCurve,
  PASE_CONFIG4,
  PaseInitiatorEC,
  passwordScalar,
  step2GrHash,
  verifyZkp,
} from './pase-ec';
import { bnToLeFixed } from './pase';

test('P-224 scalar multiplication matches OpenSSL ECDH', () => {
  for (let i = 0; i < 4; i++) {
    const ecdh = createECDH('secp224r1');
    const pub = ecdh.generateKeys(undefined, 'uncompressed');
    const k = BigInt('0x' + ecdh.getPrivateKey('hex'));
    const P = mul(G, k);
    assert.ok(P && onCurve(P));
    assert.equal(P.x.toString(16).padStart(56, '0'), pub.subarray(1, 29).toString('hex'));
    assert.equal(P.y.toString(16).padStart(56, '0'), pub.subarray(29, 57).toString('hex'));
  }
  assert.equal(mul(G, N), null);
  assert.equal(add(G, neg(G)), null);
});

test('point encoding is x ‖ y little-endian, 28 bytes each', () => {
  const e = encPoint(G);
  assert.equal(e.length, 56);
  assert.equal(Buffer.from(e.subarray(0, 28)).reverse().toString('hex'), 'b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21');
});

test('context data layout', () => {
  const c = contextData(true, 0x1122334455667788n, 0x99aabbccddeeff00n, 0x2001, PASE_CONFIG4);
  assert.equal(c.toString('hex'), '49' + '8877665544332211' + '00ffeeddccbbaa99' + '0120' + '01' + '01' + '54' + '04005a23' + '00');
});

test('EC-JPAKE round trip with a responder built from the same primitives', () => {
  const { encPart, decPart, randScalar, md, SIZES, PART } = _test;
  const local = 0x0000000000000142n;
  const peer = 0x18b4300001452c77n;
  const init = new PaseInitiatorEC('TESTK3', local, peer);
  const m1 = init.step1();
  assert.equal(m1.length, 12 + 2 * PART);
  assert.equal(m1.readUInt32LE(8), PASE_CONFIG4);

  // Responder (Bob): verify, x3/x4, step 2.
  const ictx = contextData(true, local, peer, 0x2001, PASE_CONFIG4);
  const rctx = contextData(false, peer, local, 0x2001, PASE_CONFIG4);
  const z1 = decPart(m1, 12);
  const z2 = decPart(m1, 12 + PART);
  assert.ok(verifyZkp(z1, G, ictx) && verifyZkp(z2, G, ictx));
  const x3 = randScalar();
  const x4 = randScalar();
  const z3 = genZkp(x3, G, rctx);
  const z4 = genZkp(x4, G, rctx);
  const sizes = (extra = 0) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE((SIZES | (extra << 24)) >>> 0);
    return b;
  };
  const r1 = Buffer.concat([sizes(), encPart(z3), encPart(z4)]);
  const s = passwordScalar('TESTK3');
  const genB = add(add(mul(G, x3), z1.gx), z2.gx);
  const zB = genZkp(md(x4 * s, N), genB, rctx);
  const r2 = Buffer.concat([sizes(), encPart(zB)]);

  const m2 = init.step2(r1, r2);
  const body = m2.subarray(0, 4 + PART);
  const zA = decPart(body, 4);
  const genA = add(z1.gx, mul(G, md(x3 + x4, N))); // Bob: G·x1 + G·(x3 + x4)
  assert.ok(verifyZkp(zA, genA, ictx));
  const K = mul(add(zA.gx, neg(mul(z2.gx, md(x4 * s, N)))), x4);
  const d = deriveSessionKeys(K, step2GrHash(body), step2GrHash(r2));
  assert.deepEqual(m2.subarray(4 + PART), d.initConfirm);
  init.finish(d.respConfirm);
  assert.deepEqual(init.keys, d.keys);

  // A different initiator (other x1/x2, other Entry Key) cannot verify Bob's step-2 proof.
  const wrong = new PaseInitiatorEC('2P112D', local, peer);
  wrong.step1();
  assert.throws(() => wrong.step2(r1, r2)); // its x1/x2 differ, so Bob's step-2 generator doesn't match
  void bnToLeFixed;
  void randomBytes;
});
