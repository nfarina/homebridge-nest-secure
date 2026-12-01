/**
 * PASE Config4: EC-JPAKE on secp224r1 (OpenWeave's default PASE config; Nest Detects accept only this).
 * Ported from OpenWeave WeavePASEEngine.cpp (…_ConfigEC, FormProtocolContextData, DeriveKeys) and
 * third_party/openssl-jpake/…/ecjpake.c, with Weave's point hash (EllipticCurve-OpenSSL.cpp):
 *
 *   point encoding   x ‖ y, each little-endian, 28 bytes (curve words × 4)
 *   scalar encoding  little-endian, 28 bytes (order words × 4)
 *   ZKP hash         SHA-256(enc(G) ‖ enc(Gr) ‖ enc(Gx) ‖ context data), as a big-endian integer
 *   context data     role ‖ local LE64 ‖ peer LE64 ‖ key id LE16 ‖ enc type ‖ pw source ‖ 'T' ‖ config LE32 ‖ alt count
 *   shared key       SHA-256(enc(K))
 *   step-2 Gr hash   SHA-256 of message bytes [56, 112): OpenWeave hashes from the start of the step-2
 *                    message, size header included, so this is NOT exactly the encoded Gr.
 *   session keys     HKDF-SHA1(salt = initiator Gr hash ‖ responder Gr hash, ikm = shared key) →
 *                    data key 16 ‖ integrity key 20 ‖ key-confirm key 32
 *   key confirm      responder = SHA-256(kck), initiator = SHA-256(responder)
 *
 *   InitiatorStep1 (1): control LE32 · sizes LE32 · config LE32 · [Gx1 Gr1 b1] [Gx2 Gr2 b2]
 *   ResponderStep1 (2): sizes LE32 · [Gx3 Gr3 b3] [Gx4 Gr4 b4]
 *   ResponderStep2 (3): sizes LE32 · [B GrB bB]
 *   InitiatorStep2 (4): sizes LE32 · [A GrA bA] · initiator key confirm (32)
 *   ResponderKeyConfirm (5): responder key confirm (32)
 */
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { constantTimeEqual } from './crypto';
import { bnFromLe, bnToBe, bnToLeFixed, PaseError } from './pase';

export const PASE_CONFIG4 = 0x235a0004;

// secp224r1
const p = 2n ** 224n - 2n ** 96n + 1n;
const a = p - 3n;
const b = 0xb4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4n;
export const N = 0xffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3dn;
const GX = 0xb70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21n;
const GY = 0xbd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34n;

export type Point = { x: bigint; y: bigint } | null; // null = point at infinity
export const G: Point = { x: GX, y: GY };

const md = (v: bigint, m: bigint) => {
  const r = v % m;
  return r < 0n ? r + m : r;
};

function inv(v: bigint, m: bigint): bigint {
  // Fermat (m prime).
  let result = 1n;
  let base = md(v, m);
  let e = m - 2n;
  while (e > 0n) {
    if (e & 1n) result = (result * base) % m;
    base = (base * base) % m;
    e >>= 1n;
  }
  return result;
}

// Jacobian coordinates for scalar multiplication.
type J = { X: bigint; Y: bigint; Z: bigint };
const J_INF: J = { X: 1n, Y: 1n, Z: 0n };

function jDouble(P: J): J {
  if (P.Z === 0n || P.Y === 0n) return J_INF;
  const Y2 = (P.Y * P.Y) % p;
  const S = (4n * P.X * Y2) % p;
  const Z2 = (P.Z * P.Z) % p;
  const M = md(3n * (P.X - Z2) * (P.X + Z2), p); // a = -3
  const X3 = md(M * M - 2n * S, p);
  const Y3 = md(M * (S - X3) - 8n * Y2 * Y2, p);
  const Z3 = (2n * P.Y * P.Z) % p;
  return { X: X3, Y: Y3, Z: Z3 };
}

function jAdd(P: J, Q: J): J {
  if (P.Z === 0n) return Q;
  if (Q.Z === 0n) return P;
  const Z1Z1 = (P.Z * P.Z) % p;
  const Z2Z2 = (Q.Z * Q.Z) % p;
  const U1 = (P.X * Z2Z2) % p;
  const U2 = (Q.X * Z1Z1) % p;
  const S1 = (P.Y * Q.Z * Z2Z2) % p;
  const S2 = (Q.Y * P.Z * Z1Z1) % p;
  if (U1 === U2) return S1 === S2 ? jDouble(P) : J_INF;
  const H = md(U2 - U1, p);
  const R = md(S2 - S1, p);
  const H2 = (H * H) % p;
  const H3 = (H * H2) % p;
  const U1H2 = (U1 * H2) % p;
  const X3 = md(R * R - H3 - 2n * U1H2, p);
  const Y3 = md(R * (U1H2 - X3) - S1 * H3, p);
  const Z3 = (H * P.Z * Q.Z) % p;
  return { X: X3, Y: Y3, Z: Z3 };
}

const toJ = (P: Point): J => (P ? { X: P.x, Y: P.y, Z: 1n } : J_INF);
function fromJ(P: J): Point {
  if (P.Z === 0n) return null;
  const zi = inv(P.Z, p);
  const zi2 = (zi * zi) % p;
  return { x: (P.X * zi2) % p, y: (P.Y * zi2 * zi) % p };
}

export function mul(P: Point, k: bigint): Point {
  let e = md(k, N);
  let R = J_INF;
  let A = toJ(P);
  while (e > 0n) {
    if (e & 1n) R = jAdd(R, A);
    A = jDouble(A);
    e >>= 1n;
  }
  return fromJ(R);
}

export const add = (P: Point, Q: Point): Point => fromJ(jAdd(toJ(P), toJ(Q)));
export const neg = (P: Point): Point => (P ? { x: P.x, y: md(-P.y, p) } : null);
export const eq = (P: Point, Q: Point) => (P === null || Q === null ? P === Q : P.x === Q.x && P.y === Q.y);

export function onCurve(P: Point): boolean {
  if (!P) return false;
  if (P.x < 0n || P.x >= p || P.y < 0n || P.y >= p) return false;
  return md(P.y * P.y - (P.x * P.x * P.x + a * P.x + b), p) === 0n;
}

const COORD = 28; // bytes per coordinate / scalar

export function encPoint(P: Point): Buffer {
  if (!P) throw new PaseError('cannot encode the point at infinity');
  return Buffer.concat([bnToLeFixed(P.x, COORD), bnToLeFixed(P.y, COORD)]);
}

export function decPoint(buf: Uint8Array): Point {
  const P = { x: bnFromLe(buf.subarray(0, COORD)), y: bnFromLe(buf.subarray(COORD, 2 * COORD)) };
  if (!onCurve(P)) throw new PaseError('PASE point is not on the curve');
  return P;
}

const sha256 = (...parts: Uint8Array[]) => {
  const h = createHash('sha256');
  for (const x of parts) h.update(x);
  return h.digest();
};

function randScalar(): bigint {
  return 1n + (BigInt('0x' + randomBytes(COORD + 8).toString('hex')) % (N - 1n));
}

export interface Zkp {
  gx: Point;
  gr: Point;
  b: bigint;
}

export function zkpHash(gen: Point, gr: Point, gx: Point, id: Uint8Array): bigint {
  return BigInt('0x' + sha256(encPoint(gen), encPoint(gr), encPoint(gx), id).toString('hex'));
}

export function genZkp(x: bigint, gen: Point, id: Uint8Array): Zkp {
  const gx = mul(gen, x);
  const r = randScalar();
  const gr = mul(gen, r);
  const h = zkpHash(gen, gr, gx, id);
  return { gx, gr, b: md(r - x * h, N) };
}

export function verifyZkp(z: Zkp, gen: Point, id: Uint8Array): boolean {
  if (!onCurve(z.gx) || !onCurve(z.gr) || z.b < 0n || z.b >= N) return false;
  const h = zkpHash(gen, z.gr, z.gx, id);
  return eq(add(mul(gen, z.b), mul(z.gx, h)), z.gr);
}

const encPart = (z: Zkp) => Buffer.concat([encPoint(z.gx), encPoint(z.gr), bnToLeFixed(z.b, COORD)]);
const PART = 2 * 2 * COORD + COORD; // 140 bytes

function decPart(buf: Buffer, off: number): Zkp {
  if (off + PART > buf.length) throw new PaseError('truncated PASE message');
  return {
    gx: decPoint(buf.subarray(off, off + 2 * COORD)),
    gr: decPoint(buf.subarray(off + 2 * COORD, off + 4 * COORD)),
    b: bnFromLe(buf.subarray(off + 4 * COORD, off + PART)),
  };
}

/** Context data identifying one side of the exchange (FormProtocolContextData). */
export function contextData(isInitiator: boolean, local: bigint, peer: bigint, keyId: number, config: number): Buffer {
  const c = Buffer.alloc(27);
  c[0] = isInitiator ? 0x49 : 0x52; // 'I' / 'R'
  c.writeBigUInt64LE(local, 1);
  c.writeBigUInt64LE(peer, 9);
  c.writeUInt16LE(keyId, 17);
  c[19] = 1; // encryption type AES128CTRSHA1
  c[20] = 1; // password source: pairing code
  c[21] = 0x54; // 'T': key confirmation
  c.writeUInt32LE(config, 22);
  c[26] = 0; // alternate configs
  return c;
}

function hkdfSha1(salt: Buffer, ikm: Buffer, length: number): Buffer {
  const prk = createHmac('sha1', salt).update(ikm).digest();
  const out: Buffer[] = [];
  let t = Buffer.alloc(0);
  for (let i = 1; Buffer.concat(out).length < length; i++) {
    t = createHmac('sha1', prk).update(Buffer.concat([t, Buffer.from([i])])).digest();
    out.push(t);
  }
  return Buffer.concat(out).subarray(0, length);
}

/** Hash used as key salt: SHA-256 of step-2 message bytes [56, 112) (see header comment). */
export const step2GrHash = (step2Message: Buffer) => sha256(step2Message.subarray(2 * COORD, 4 * COORD));

/** Shared key and session keys, shared by initiator and (test) responder. */
export function deriveSessionKeys(shared: Point, initGrHash: Buffer, respGrHash: Buffer) {
  const km = hkdfSha1(Buffer.concat([initGrHash, respGrHash]), sha256(encPoint(shared)), 16 + 20 + 32);
  const respConfirm = sha256(km.subarray(36, 68));
  return {
    keys: { dataKey: km.subarray(0, 16), integrityKey: km.subarray(16, 36) },
    respConfirm,
    initConfirm: sha256(respConfirm),
  };
}

export const passwordScalar = (entryKey: string) => BigInt('0x' + Buffer.from(entryKey, 'ascii').toString('hex'));
const SIZES = 14 | (14 << 8) | (7 << 16); // gx, gr, b in 32-bit words

export class PaseInitiatorEC {
  readonly config = PASE_CONFIG4;
  private readonly localCtx: Buffer;
  private readonly peerCtx: Buffer;
  private readonly s: bigint;
  private x1 = 0n;
  private x2 = 0n;
  private gx1: Point = null;
  private gx2: Point = null;
  private respConfirm?: Buffer;
  keys?: { dataKey: Buffer; integrityKey: Buffer };

  constructor(
    entryKey: string,
    readonly localNodeId: bigint,
    readonly peerNodeId: bigint,
    readonly keyId = 0x2001,
  ) {
    const code = entryKey.trim().toUpperCase();
    if (!/^[0-9A-Z]{6}$/.test(code)) throw new PaseError('Entry Key must be 6 letters/digits');
    this.s = passwordScalar(code);
    this.localCtx = contextData(true, localNodeId, peerNodeId, keyId, PASE_CONFIG4);
    this.peerCtx = contextData(false, peerNodeId, localNodeId, keyId, PASE_CONFIG4);
  }

  step1(): Buffer {
    this.x1 = randScalar();
    this.x2 = randScalar();
    const z1 = genZkp(this.x1, G, this.localCtx);
    const z2 = genZkp(this.x2, G, this.localCtx);
    this.gx1 = z1.gx;
    this.gx2 = z2.gx;
    const head = Buffer.alloc(12);
    head.writeUInt32LE((this.keyId | (1 << 16) | (1 << 20) | 0x80000000) >>> 0, 0); // key id, enc type 1, pw source 1, key confirm
    head.writeUInt32LE(SIZES, 4);
    head.writeUInt32LE(PASE_CONFIG4, 8);
    return Buffer.concat([head, encPart(z1), encPart(z2)]);
  }

  /** Process ResponderStep1 + ResponderStep2; returns InitiatorStep2. */
  step2(responderStep1: Uint8Array, responderStep2: Uint8Array): Buffer {
    const r1 = Buffer.from(responderStep1);
    const r2 = Buffer.from(responderStep2);
    if ((r1.readUInt32LE(0) & 0xffffff) !== SIZES || (r2.readUInt32LE(0) & 0xffffff) !== SIZES) {
      throw new PaseError(`unexpected PASE field sizes 0x${r1.readUInt32LE(0).toString(16)}/0x${r2.readUInt32LE(0).toString(16)}`);
    }
    const z3 = decPart(r1, 4);
    const z4 = decPart(r1, 4 + PART);
    const zB = decPart(r2, 4);
    // Responder's step-2 generator: G·(x1 + x2) + G·x3
    const genB = add(z3.gx, mul(G, md(this.x1 + this.x2, N)));
    if (!verifyZkp(z3, G, this.peerCtx) || !verifyZkp(z4, G, this.peerCtx) || !verifyZkp(zB, genB, this.peerCtx)) {
      throw new PaseError('PASE proof verification failed (wrong Entry Key?)');
    }

    // Our step 2: generator G·x1 + G·x3 + G·x4, secret x2·s.
    const genA = add(add(mul(G, this.x1), z3.gx), z4.gx);
    const zA = genZkp(md(this.x2 * this.s, N), genA, this.localCtx);
    const sizes = Buffer.alloc(4);
    sizes.writeUInt32LE((SIZES | (8 << 24)) >>> 0); // + key confirm hash, 8 words
    const body = Buffer.concat([sizes, encPart(zA)]);

    // K = (B − G·x4·x2·s)·x2
    const K = mul(add(zB.gx, neg(mul(z4.gx, md(this.x2 * this.s, N)))), this.x2);
    const d = deriveSessionKeys(K, step2GrHash(body), step2GrHash(r2));
    this.keys = d.keys;
    this.respConfirm = d.respConfirm;
    return Buffer.concat([body, d.initConfirm]);
  }

  finish(responderKeyConfirm: Uint8Array): void {
    if (!this.respConfirm || !constantTimeEqual(Buffer.from(responderKeyConfirm), this.respConfirm)) {
      throw new PaseError('PASE key confirmation failed (wrong Entry Key?)');
    }
  }
}

// Exposed for the round-trip test (a responder built from the same primitives).
export const _test = { encPart, decPart, randScalar, md, SIZES, PART, bnToBe };
