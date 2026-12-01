/**
 * Crypto primitives for Weave, on Node's built-in OpenSSL only.
 *
 * Node's JWK import doesn't support P-224, so EC keys are built from raw bytes as SEC1/SPKI DER.
 */
import {
  createCipheriv,
  createECDH,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  hkdfSync,
  sign,
  timingSafeEqual,
  verify,
  type KeyObject,
} from 'node:crypto';
import { CASEConfig, CurveId } from './constants';

export interface CurveInfo {
  /** OpenSSL curve name, for createECDH. */
  name: string;
  /** DER-encoded named-curve OID (with tag and length). */
  oidDer: Uint8Array;
  /** Field size in bytes. */
  size: number;
}

const CURVES = new Map<number, CurveInfo>([
  [CurveId.secp224r1, { name: 'secp224r1', oidDer: Buffer.from('06052b81040021', 'hex'), size: 28 }],
  [CurveId.prime256v1, { name: 'prime256v1', oidDer: Buffer.from('06082a8648ce3d030107', 'hex'), size: 32 }],
]);

const EC_PUBLIC_KEY_OID = Buffer.from('06072a8648ce3d0201', 'hex');

export function curveInfo(curveId: number): CurveInfo {
  const c = CURVES.get(curveId);
  if (!c) throw new Error(`unsupported Weave curve id 0x${curveId.toString(16)}`);
  return c;
}

export function isSupportedCurve(curveId: number): boolean {
  return CURVES.has(curveId);
}

// ---------------------------------------------------------------------------
// Minimal DER
// ---------------------------------------------------------------------------

function derLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  for (let v = len; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function der(tag: number, ...parts: Uint8Array[]): Buffer {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
}

function leftPad(bytes: Uint8Array, size: number): Buffer {
  if (bytes.length > size) {
    // Allow a leading zero from big-integer encodings.
    const trimmed = Buffer.from(bytes).subarray(bytes.length - size);
    if (Buffer.from(bytes).subarray(0, bytes.length - size).some((b) => b !== 0)) {
      throw new RangeError(`integer longer than ${size} bytes`);
    }
    return trimmed;
  }
  return Buffer.concat([Buffer.alloc(size - bytes.length), bytes]);
}

/** EC private key from its raw scalar (I2OSP, possibly short) and optional X9.62 public point. */
export function ecPrivateKey(curveId: number, scalar: Uint8Array, publicPoint?: Uint8Array): KeyObject {
  const c = curveInfo(curveId);
  const parts: Uint8Array[] = [der(0x02, Buffer.from([1])), der(0x04, leftPad(scalar, c.size)), der(0xa0, c.oidDer)];
  if (publicPoint) parts.push(der(0xa1, der(0x03, Buffer.from([0]), publicPoint)));
  return createPrivateKey({ key: der(0x30, ...parts), format: 'der', type: 'sec1' });
}

/** EC public key from an X9.62 encoded point. */
export function ecPublicKey(curveId: number, point: Uint8Array): KeyObject {
  const c = curveInfo(curveId);
  const spki = der(0x30, der(0x30, EC_PUBLIC_KEY_OID, c.oidDer), der(0x03, Buffer.from([0]), point));
  return createPublicKey({ key: spki, format: 'der', type: 'spki' });
}

// ---------------------------------------------------------------------------
// ECDSA with Weave signature encoding
// ---------------------------------------------------------------------------

/** r and s "in ASN.1 integer encoding": minimal big-endian, with a leading 0x00 if the top bit is set. */
export interface WeaveEcdsaSignature {
  r: Uint8Array;
  s: Uint8Array;
}

function toAsn1Int(fixed: Uint8Array): Uint8Array {
  let i = 0;
  while (i < fixed.length - 1 && fixed[i] === 0) i++;
  const v = fixed.subarray(i);
  return v[0] & 0x80 ? Buffer.concat([Buffer.from([0]), v]) : Buffer.from(v);
}

export type HashName = 'sha1' | 'sha256';

export function caseHashName(config: number): HashName {
  if (config === CASEConfig.Config1) return 'sha1';
  if (config === CASEConfig.Config2) return 'sha256';
  throw new Error(`unsupported CASE config 0x${config.toString(16)}`);
}

export function hashLength(h: HashName): number {
  return h === 'sha1' ? 20 : 32;
}

export function hash(h: HashName, data: Uint8Array): Buffer {
  return createHash(h).update(data).digest();
}

/** ECDSA over `hash(data)`, matching OpenWeave's ECDSA_do_sign(hash(data)). */
export function ecdsaSign(curveId: number, h: HashName, data: Uint8Array, key: KeyObject): WeaveEcdsaSignature {
  const size = curveInfo(curveId).size;
  const sig = sign(h, data, { key, dsaEncoding: 'ieee-p1363' });
  return { r: toAsn1Int(sig.subarray(0, size)), s: toAsn1Int(sig.subarray(size)) };
}

export function ecdsaVerify(curveId: number, h: HashName, data: Uint8Array, key: KeyObject, sig: WeaveEcdsaSignature): boolean {
  const size = curveInfo(curveId).size;
  let p1363: Buffer;
  try {
    p1363 = Buffer.concat([leftPad(sig.r, size), leftPad(sig.s, size)]);
  } catch {
    return false;
  }
  return verify(h, data, { key, dsaEncoding: 'ieee-p1363' }, p1363);
}

// ---------------------------------------------------------------------------
// ECDH, HKDF
// ---------------------------------------------------------------------------

export interface EphemeralKey {
  publicPoint: Buffer;
  /** X coordinate of the shared point, left-padded to the field size (OpenWeave ECDHComputeSharedSecret). */
  sharedSecret(peerPoint: Uint8Array): Buffer;
}

export function newEphemeralKey(curveId: number): EphemeralKey {
  const ecdh = createECDH(curveInfo(curveId).name);
  const publicPoint = ecdh.generateKeys(undefined, 'uncompressed');
  return { publicPoint, sharedSecret: (peer) => ecdh.computeSecret(peer) };
}

export function hkdf(h: HashName, ikm: Uint8Array, salt: Uint8Array, length: number, info: Uint8Array = Buffer.alloc(0)): Buffer {
  return Buffer.from(hkdfSync(h, ikm, salt, info, length));
}

export function hmacSha1(key: Uint8Array, ...parts: Uint8Array[]): Buffer {
  const m = createHmac('sha1', key);
  for (const p of parts) m.update(p);
  return m.digest();
}

/**
 * AES-128-CTR with Weave's counter block: sending node id (BE64) | message id (BE32) | block counter (BE32, from 0).
 */
export function aes128ctr(key: Uint8Array, sourceNodeId: bigint, messageId: number, data: Uint8Array): Buffer {
  const iv = Buffer.alloc(16);
  iv.writeBigUInt64BE(sourceNodeId, 0);
  iv.writeUInt32BE(messageId >>> 0, 8);
  const c = createCipheriv('aes-128-ctr', key, iv);
  return Buffer.concat([c.update(data), c.final()]);
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}
