/**
 * PASE (Password Authenticated Session Establishment) initiator, Config1: J-PAKE over the 1024-bit MODP
 * group with SHA-1 ZKPs, keyed by the device's 6-character Entry Key. Ported from NSR's pure-Python
 * implementation (guard_ble_provision.py / pase_crypto.py), which works against a real Guard.
 *
 *   InitiatorStep1 (1): control LE32 · sizes LE32 · config LE32 · g^x1 · g^x2 · ZKP(x1) · ZKP(x2)
 *   ResponderStep1 (2): sizes LE32 · g^x3 · g^x4 · ZKP(x3) · ZKP(x4)
 *   ResponderStep2 (3): sizes LE32 · B · ZKP(x4·s)
 *   InitiatorStep2 (4): sizes LE32 · A · ZKP(x2·s) · initiator key confirm
 *   ResponderKeyConfirm (5): responder key confirm
 * Big numbers are little-endian, fixed width (128 bytes; ZKP b values 20 bytes).
 */
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { constantTimeEqual } from './crypto';

export const P = BigInt(
  '0xE0A67598CD1B763BC98C8ABB333E5DDA0CD3AA0E5E1FB5BA8A7B4EABC10BA338FAE06DD4B90FDA70D7CF0CB0C638BE3341BEC0AF8A7330A3307DED2299A0EE60' +
    '6DF035177A239C34A912C202AA5F83B9C4A7CF0235B5316BFC6EFB9A248411258B30B839AF172440F32563056CB67A861158DDD90E6A894C72A5BBEF9E286C6B',
);
export const Q = BigInt('0xE950511EAB424B9A19A2AEB4E159B7844C589C4F');
export const G = BigInt(
  '0xD29D5121B0423C2769AB21843E5A3240FF19CACC792264E3BB6BE4F78EDD1B15C4DFF7F1D905431F0AB16790E1F773B5CE01C804E509066A9919F5195F4ABC58' +
    '189FD9FF987389CB5BEDF21B4DAB4F8B76A055FFE2770988FE2EC2DE11AD92219F0B351869AC24DA3D7BA87011A701CE8EE7BFE49486ED4527B7186CA4610A75',
);
export const PASE_CONFIG1 = 0x235a0001;

export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

const mod = (a: bigint, m: bigint) => ((a % m) + m) % m;

function randBelow(n: bigint): bigint {
  // Rejection-free enough: 64 extra bits of randomness make the bias negligible.
  const bytes = (n.toString(16).length + 1) >> 1;
  return BigInt('0x' + randomBytes(bytes + 8).toString('hex')) % n;
}

export function bnToBe(n: bigint): Buffer {
  if (n === 0n) return Buffer.alloc(0);
  let h = n.toString(16);
  if (h.length & 1) h = '0' + h;
  return Buffer.from(h, 'hex');
}

export function bnToLeFixed(n: bigint, size: number): Buffer {
  const be = bnToBe(n);
  if (be.length > size) throw new RangeError('big number too large for field');
  return Buffer.concat([Buffer.alloc(size - be.length), be]).reverse();
}

export function bnFromLe(b: Uint8Array): bigint {
  const be = Buffer.from(b).reverse();
  return be.length ? BigInt('0x' + be.toString('hex')) : 0n;
}

/** OpenWeave's big-number hash encoding: 0x00 ‖ big-endian magnitude (0 → 00 00). */
function bnHashBytes(n: bigint): Buffer {
  return n === 0n ? Buffer.from([0, 0]) : Buffer.concat([Buffer.from([0]), bnToBe(n)]);
}

const sha1 = (...parts: Uint8Array[]) => {
  const h = createHash('sha1');
  for (const p of parts) h.update(p);
  return h.digest();
};

export function zkpHash(g: bigint, gr: bigint, gx: bigint, name: string): bigint {
  const parts: Buffer[] = [];
  for (const v of [bnToBe(g), bnToBe(gr), bnToBe(gx), Buffer.from(name, 'ascii')]) {
    const len = Buffer.alloc(2);
    len.writeUInt16BE(v.length);
    parts.push(len, v);
  }
  return BigInt('0x' + sha1(...parts).toString('hex'));
}

export function genZkp(x: bigint, g: bigint, name: string): { gx: bigint; gr: bigint; b: bigint } {
  const gx = modPow(g, x, P);
  const r = randBelow(Q);
  const gr = modPow(g, r, P);
  const h = zkpHash(g, gr, gx, name);
  return { gx, gr, b: mod(r - x * h, Q) };
}

export function verifyZkp(gx: bigint, gr: bigint, b: bigint, g: bigint, name: string): boolean {
  if (!(gx > 1n && gx < P && gr > 0n && gr < P && b >= 0n && b < Q)) return false;
  if (modPow(gx, Q, P) !== 1n || modPow(gr, Q, P) !== 1n) return false;
  const h = zkpHash(g, gr, gx, name);
  return (modPow(g, b, P) * modPow(gx, mod(h, Q), P)) % P === gr;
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

const hexId = (v: bigint | number, width: number) => v.toString(16).toUpperCase().padStart(width, '0');

export class PaseError extends Error {}

export class PaseInitiator {
  private readonly localCtx: string;
  private readonly peerCtx: string;
  private x1 = 0n;
  private x2 = 0n;
  private gx1 = 0n;
  private gx2 = 0n;
  private gx3 = 0n;
  private gx4 = 0n;
  private respConfirm?: Buffer;
  keys?: { dataKey: Buffer; integrityKey: Buffer };

  constructor(
    private readonly entryKey: string,
    readonly localNodeId: bigint,
    readonly peerNodeId: bigint,
    readonly keyId = 0x2001,
  ) {
    const code = entryKey.trim().toUpperCase();
    if (!/^[0-9A-Z]{6}$/.test(code)) throw new PaseError('Entry Key must be 6 letters/digits');
    this.entryKey = code;
    const tail = `${hexId(keyId, 4)},1,1,T,${hexId(PASE_CONFIG1, 8)},00`;
    this.localCtx = `I,${hexId(localNodeId, 16)},${hexId(peerNodeId, 16)},${tail}`;
    this.peerCtx = `R,${hexId(peerNodeId, 16)},${hexId(localNodeId, 16)},${tail}`;
  }

  step1(): Buffer {
    this.x1 = randBelow(Q);
    this.x2 = 1n + randBelow(Q - 1n);
    const z1 = genZkp(this.x1, G, this.localCtx);
    const z2 = genZkp(this.x2, G, this.localCtx);
    this.gx1 = z1.gx;
    this.gx2 = z2.gx;
    const head = Buffer.alloc(12);
    head.writeUInt32LE((this.keyId | (1 << 16) | (1 << 20) | 0x80000000) >>> 0, 0); // key id, enc type 1, key confirm, …
    head.writeUInt32LE(32 | (32 << 8) | (5 << 16), 4); // sizes in 32-bit words: gx 128 B, gr 128 B, zkp b 20 B
    head.writeUInt32LE(PASE_CONFIG1, 8);
    return Buffer.concat([
      head,
      bnToLeFixed(z1.gx, 128),
      bnToLeFixed(z2.gx, 128),
      bnToLeFixed(z1.gr, 128),
      bnToLeFixed(z1.b, 20),
      bnToLeFixed(z2.gr, 128),
      bnToLeFixed(z2.b, 20),
    ]);
  }

  /** Process ResponderStep1 + ResponderStep2; returns InitiatorStep2. */
  step2(responderStep1: Uint8Array, responderStep2: Uint8Array): Buffer {
    const r1 = Buffer.from(responderStep1);
    const r2 = Buffer.from(responderStep2);
    const fields = (b: Buffer, layout: ('gx' | 'gr' | 'zkp')[]) => {
      const sizes = b.readUInt32LE(0);
      const len = { gx: (sizes & 0xff) * 4, gr: ((sizes >> 8) & 0xff) * 4, zkp: ((sizes >> 16) & 0xff) * 4 };
      let off = 4;
      return layout.map((k) => {
        if (off + len[k] > b.length) throw new PaseError('truncated PASE responder message');
        const v = bnFromLe(b.subarray(off, off + len[k]));
        off += len[k];
        return v;
      });
    };
    const [gx3, gx4, gr3, b3, gr4, b4] = fields(r1, ['gx', 'gx', 'gr', 'zkp', 'gr', 'zkp']);
    const [B, grB, bB] = fields(r2, ['gx', 'gr', 'zkp']);
    this.gx3 = gx3;
    this.gx4 = gx4;
    const ok =
      verifyZkp(gx3, gr3, b3, G, this.peerCtx) &&
      verifyZkp(gx4, gr4, b4, G, this.peerCtx) &&
      verifyZkp(B, grB, bB, (gx3 * this.gx1 * this.gx2) % P, this.peerCtx);
    if (!ok) throw new PaseError('PASE proof verification failed (wrong Entry Key?)');

    const s = BigInt('0x' + Buffer.from(this.entryKey, 'ascii').toString('hex'));
    // K = (B / g^(x2·x4·s))^x2
    const shared = modPow((B * modPow(modPow(gx4, this.x2, P), Q - s, P)) % P, this.x2, P);
    const zA = genZkp(mod(this.x2 * s, Q), (this.gx1 * gx3 * gx4) % P, this.localCtx);
    const salt = Buffer.concat([sha1(bnHashBytes(zA.gr)), sha1(bnHashBytes(grB))]);
    const km = hkdfSha1(salt, bnHashBytes(shared), 56);
    this.keys = { dataKey: km.subarray(0, 16), integrityKey: km.subarray(16, 36) };
    this.respConfirm = sha1(km.subarray(36, 56));
    const initConfirm = sha1(this.respConfirm);
    const head = Buffer.alloc(4);
    head.writeUInt32LE((32 | (32 << 8) | (5 << 16) | (5 << 24)) >>> 0);
    return Buffer.concat([head, bnToLeFixed(zA.gx, 128), bnToLeFixed(zA.gr, 128), bnToLeFixed(zA.b, 20), initConfirm]);
  }

  /** Check ResponderKeyConfirm. */
  finish(responderKeyConfirm: Uint8Array): void {
    if (!this.respConfirm || !constantTimeEqual(Buffer.from(responderKeyConfirm), this.respConfirm)) {
      throw new PaseError('PASE key confirmation failed (wrong Entry Key?)');
    }
  }
}
