/**
 * Weave certificates: the X.509 TBSCertificate DER their signatures cover (port of OpenWeave
 * WeaveToX509.cpp DecodeConvertTBSCert), and generating new certificates.
 *
 * Weave certificate TLV (Security:1): 1 serial · 2 sig algo · 3 issuer DN (path) · 4 not-before ·
 * 5 not-after · 6 subject DN · 7 public key algo · 8 curve id · 10 EC public key · 128.. extensions ·
 * 12 ECDSA signature {1: r, 2: s}. The DER follows the TLV element order.
 *
 * DN: one attribute; context tag = attribute OID number (| 0x80 → PrintableString). Weave id
 * attributes (DeviceId 17, ServiceEndpointId 18, CAId 19, SoftwarePublisherId 20) are uint64 in TLV
 * and 16 uppercase hex characters (UTF8String) in DER.
 * Times are packed: (((((y−2000)·12 + m−1)·31 + d−1)·24 + h)·60 + min)·60 + s; 0 = no expiry (9999).
 */
import { createHash, randomBytes, type KeyObject } from 'node:crypto';
import { Profile, SecurityTag } from './constants';
import { ecdsaSign, ecdsaVerify, type HashName } from './crypto';
import { asBigInt, asNumber, field, tlv, type TlvElement } from './tlv';

// ---------------------------------------------------------------------------
// OIDs (OpenWeave gen-oid-table.py)
// ---------------------------------------------------------------------------

const NEST_WEAVE = [1, 3, 6, 1, 4, 1, 41387, 1];
const ATTRIBUTE_OIDS: Record<number, number[]> = {
  1: [2, 5, 4, 3], // CommonName
  2: [2, 5, 4, 4],
  3: [2, 5, 4, 5],
  4: [2, 5, 4, 6],
  5: [2, 5, 4, 7],
  6: [2, 5, 4, 8],
  7: [2, 5, 4, 10],
  8: [2, 5, 4, 11],
  9: [2, 5, 4, 12],
  10: [2, 5, 4, 41],
  11: [2, 5, 4, 42],
  12: [2, 5, 4, 43],
  13: [2, 5, 4, 44],
  14: [2, 5, 4, 46],
  15: [2, 5, 4, 65],
  16: [0, 9, 2342, 19200300, 100, 1, 25], // DomainComponent
  17: [...NEST_WEAVE, 1], // WeaveDeviceId
  18: [...NEST_WEAVE, 2], // WeaveServiceEndpointId
  19: [...NEST_WEAVE, 3], // WeaveCAId
  20: [...NEST_WEAVE, 4], // WeaveSoftwarePublisherId
};
export const Attr = { CommonName: 1, WeaveDeviceId: 17, WeaveServiceEndpointId: 18, WeaveCAId: 19 } as const;
const WEAVE_ID_ATTRS = new Set([17, 18, 19, 20]);

const SIG_ALGO_OIDS: Record<number, number[]> = {
  4: [1, 2, 840, 10045, 4, 1], // ECDSAWithSHA1
  5: [1, 2, 840, 10045, 4, 3, 2], // ECDSAWithSHA256
};
export const SigAlgo = { ECDSAWithSHA1: 4, ECDSAWithSHA256: 5 } as const;
const PUBKEY_ALGO_OIDS: Record<number, number[]> = { 2: [1, 2, 840, 10045, 2, 1] };
const CURVE_OIDS: Record<number, number[]> = {
  27: [1, 2, 840, 10045, 3, 1, 7], // prime256v1
  37: [1, 3, 132, 0, 33], // secp224r1
};
const EXTENSION_OIDS: Record<number, number[]> = {
  128: [2, 5, 29, 35], // AuthorityKeyIdentifier
  129: [2, 5, 29, 14], // SubjectKeyIdentifier
  130: [2, 5, 29, 15], // KeyUsage
  131: [2, 5, 29, 19], // BasicConstraints
  132: [2, 5, 29, 37], // ExtendedKeyUsage
};
const KEY_PURPOSE_OIDS: Record<number, number[]> = {
  1: [1, 3, 6, 1, 5, 5, 7, 3, 1], // ServerAuth
  2: [1, 3, 6, 1, 5, 5, 7, 3, 2], // ClientAuth
};

// ---------------------------------------------------------------------------
// DER
// ---------------------------------------------------------------------------

function derLen(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const der = (tag: number, ...parts: Uint8Array[]) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
};
const seq = (...p: Uint8Array[]) => der(0x30, ...p);

function oid(arcs: number[] | undefined): Buffer {
  if (!arcs) throw new Error('unknown OID');
  const out: number[] = [arcs[0] * 40 + arcs[1]];
  for (const a of arcs.slice(2)) {
    const tmp: number[] = [a & 0x7f];
    for (let v = Math.floor(a / 128); v > 0; v = Math.floor(v / 128)) tmp.unshift((v & 0x7f) | 0x80);
    out.push(...tmp);
  }
  return der(0x06, Buffer.from(out));
}

/** INTEGER from a signed 64-bit value, minimal two's complement (ASN1Writer::PutInteger). */
function derInt(v: number): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigInt64BE(BigInt(v));
  let i = 0;
  while (i < 7 && ((b[i] === 0 && !(b[i + 1] & 0x80)) || (b[i] === 0xff && b[i + 1] & 0x80))) i++;
  return der(0x02, b.subarray(i));
}

/** BIT STRING from a flags value, bit 0 = first bit (ASN1Writer::PutBitString(uint32_t)). */
function derBitFlags(val: number): Buffer {
  if (val === 0) return der(0x03, Buffer.from([0]));
  const reverse = (x: number) => {
    let r = 0;
    for (let i = 0; i < 8; i++) r |= ((x >> i) & 1) << (7 - i);
    return r;
  };
  const bytes: number[] = [];
  for (let v = val; v > 0; v >>>= 8) bytes.push(reverse(v & 0xff));
  const highest = 31 - Math.clz32(val);
  return der(0x03, Buffer.from([7 - (highest % 8), ...bytes]));
}

export function unpackCertTime(packed: number): Date | 'none' {
  if (packed === 0) return 'none';
  let t = packed;
  const s = t % 60;
  t = Math.floor(t / 60);
  const mi = t % 60;
  t = Math.floor(t / 60);
  const h = t % 24;
  t = Math.floor(t / 24);
  const d = (t % 31) + 1;
  t = Math.floor(t / 31);
  const mo = (t % 12) + 1;
  t = Math.floor(t / 12);
  return new Date(Date.UTC(t + 2000, mo - 1, d, h, mi, s));
}

export function packCertTime(date: Date): number {
  return (((((date.getUTCFullYear() - 2000) * 12 + date.getUTCMonth()) * 31 + date.getUTCDate() - 1) * 24 + date.getUTCHours()) * 60 + date.getUTCMinutes()) * 60 + date.getUTCSeconds();
}

function derTime(packed: number): Buffer {
  const t = unpackCertTime(packed);
  const [y, mo, d, h, mi, s] = t === 'none' ? [9999, 12, 31, 23, 59, 59] : [t.getUTCFullYear(), t.getUTCMonth() + 1, t.getUTCDate(), t.getUTCHours(), t.getUTCMinutes(), t.getUTCSeconds()];
  const two = (n: number) => String(n % 100).padStart(2, '0');
  const str = `${two(Math.floor(y / 100))}${two(y)}${two(mo)}${two(d)}${two(h)}${two(mi)}${two(s)}Z`;
  return y >= 2050 ? der(0x18, Buffer.from(str)) : der(0x17, Buffer.from(str.slice(2)));
}

function derName(dn: TlvElement): Buffer {
  if (dn.type !== 'path' || dn.value.length !== 1) throw new Error('only single-attribute DNs are supported');
  const a = dn.value[0];
  if (typeof a.tag !== 'number') throw new Error('DN attribute must have a context tag');
  const num = a.tag & 0x7f;
  let value: Buffer;
  if (WEAVE_ID_ATTRS.has(num)) {
    const id = asBigInt(a);
    if (id === undefined) throw new Error('Weave id attribute must be an unsigned integer');
    value = der(0x0c, Buffer.from(id.toString(16).toUpperCase().padStart(16, '0')));
  } else {
    if (a.type !== 'utf8') throw new Error('DN attribute must be a string');
    const tag = num >= 17 ? 0x0c : num === 16 ? 0x16 : a.tag & 0x80 ? 0x13 : 0x0c;
    value = der(tag, Buffer.from(a.value, 'utf8'));
  }
  return seq(der(0x31, seq(oid(ATTRIBUTE_OIDS[num]), value)));
}

function derExtension(ext: TlvElement): Buffer {
  const num = ext.tag as number;
  const kids = ext.type === 'struct' ? ext.value : [];
  const critical = kids.find((c) => c.tag === 1 && c.type === 'bool')?.value === true;
  let inner: Buffer;
  switch (num) {
    case 128: {
      const id = field(ext, 2);
      inner = seq(id?.type === 'bytes' ? der(0x80, id.value) : Buffer.alloc(0));
      break;
    }
    case 129: {
      const id = field(ext, 2);
      if (id?.type !== 'bytes') throw new Error('SubjectKeyIdentifier missing');
      inner = der(0x04, id.value);
      break;
    }
    case 130:
      inner = derBitFlags(asNumber(field(ext, 2)) ?? 0);
      break;
    case 131: {
      const parts: Buffer[] = [];
      if (field(ext, 2)?.value === true) parts.push(der(0x01, Buffer.from([0xff])));
      const pl = asNumber(field(ext, 3));
      if (pl !== undefined) parts.push(derInt(pl));
      inner = seq(...parts);
      break;
    }
    case 132: {
      const purposes = field(ext, 2);
      inner = seq(...(purposes?.type === 'array' ? purposes.value.map((p) => oid(KEY_PURPOSE_OIDS[asNumber(p) ?? 0])) : []));
      break;
    }
    default:
      throw new Error(`unsupported certificate extension ${num}`);
  }
  return seq(oid(EXTENSION_OIDS[num]), ...(critical ? [der(0x01, Buffer.from([0xff]))] : []), der(0x04, inner));
}

/** DER TBSCertificate for a Weave certificate TLV element (what its ECDSA signature covers). */
export function tbsCertificate(cert: TlvElement): Buffer {
  if (cert.type !== 'struct') throw new Error('certificate is not a structure');
  const f = (n: number) => {
    const e = field(cert, n);
    if (!e) throw new Error(`certificate field ${n} missing`);
    return e;
  };
  const serial = f(1);
  if (serial.type !== 'bytes') throw new Error('serial must be bytes');
  const sigAlgo = asNumber(f(2))!;
  const curve = (asNumber(f(8))! & 0xffff) as number;
  const pub = f(10);
  if (pub.type !== 'bytes') throw new Error('public key must be bytes');
  const exts = cert.value.filter((c) => typeof c.tag === 'number' && c.tag >= 128 && c.tag <= 255);
  return seq(
    der(0xa0, derInt(2)),
    der(0x02, serial.value),
    seq(oid(SIG_ALGO_OIDS[sigAlgo])),
    derName(f(3)),
    seq(derTime(asNumber(f(4))!), derTime(asNumber(f(5))!)),
    derName(f(6)),
    seq(seq(oid(PUBKEY_ALGO_OIDS[asNumber(f(7))!]), oid(CURVE_OIDS[curve])), der(0x03, Buffer.from([0]), pub.value)),
    ...(exts.length ? [der(0xa3, seq(...exts.map(derExtension)))] : []),
  );
}

const sigHash = (sigAlgo: number): HashName => (sigAlgo === SigAlgo.ECDSAWithSHA1 ? 'sha1' : 'sha256');

/** Verify a Weave certificate's signature with the issuer's public key. */
export function verifyCertificate(cert: TlvElement, issuerKey: KeyObject, issuerCurveId: number): boolean {
  const sig = field(cert, 12);
  const r = sig && field(sig, 1);
  const s = sig && field(sig, 2);
  if (r?.type !== 'bytes' || s?.type !== 'bytes') return false;
  return ecdsaVerify(issuerCurveId, sigHash(asNumber(field(cert, 2)) ?? 5), tbsCertificate(cert), issuerKey, { r: r.value, s: s.value });
}

// ---------------------------------------------------------------------------
// Generation
// ---------------------------------------------------------------------------

export interface CertSpec {
  issuer: { attr: number; id: bigint | string };
  subject: { attr: number; id: bigint | string };
  curveId: number;
  publicPoint: Uint8Array;
  notBefore: Date;
  notAfter: Date;
  /** BasicConstraints: CA flag (CA certs) or not. */
  isCA: boolean;
  keyUsage: number;
  /** ExtendedKeyUsage purposes (1 server auth, 2 client auth), if any. */
  keyPurposes?: number[];
  subjectKeyId: Uint8Array;
  authorityKeyId: Uint8Array;
}

/** Subject key id as the weave tool computes it: last 8 bytes of SHA-1 of the public key point. */
export function keyIdFor(publicPoint: Uint8Array): Buffer {
  return createHash('sha1').update(publicPoint).digest().subarray(12);
}

function dnAttr(attr: number, id: bigint | string): TlvElement {
  return typeof id === 'bigint' ? tlv.uint(attr, id) : tlv.utf8(attr, id);
}

/** Build and sign a Weave certificate (ECDSA with SHA-256), in the field order the weave tool uses. */
export function makeCertificate(spec: CertSpec, signingKey: KeyObject, signingCurveId: number): TlvElement {
  const serial = randomBytes(8);
  serial[0] &= 0x7f; // positive INTEGER
  const fields: TlvElement[] = [
    tlv.bytes(1, serial),
    tlv.uint(2, SigAlgo.ECDSAWithSHA256),
    tlv.path(3, [dnAttr(spec.issuer.attr, spec.issuer.id)]),
    tlv.uint(4, packCertTime(spec.notBefore)),
    tlv.uint(5, packCertTime(spec.notAfter)),
    tlv.path(6, [dnAttr(spec.subject.attr, spec.subject.id)]),
    tlv.uint(7, 2),
    tlv.uint(8, spec.curveId),
    tlv.bytes(10, spec.publicPoint),
    tlv.struct(131, spec.isCA ? [tlv.bool(1, true), tlv.bool(2, true)] : [tlv.bool(1, true)]),
    tlv.struct(130, [tlv.bool(1, true), tlv.uint(2, spec.keyUsage)]),
    ...(spec.keyPurposes ? [tlv.struct(132, [tlv.bool(1, true), tlv.array(2, spec.keyPurposes.map((p) => tlv.uint(null, p)))])] : []),
    tlv.struct(129, [tlv.bytes(2, spec.subjectKeyId)]),
    tlv.struct(128, [tlv.bytes(2, spec.authorityKeyId)]),
  ];
  const cert = tlv.struct({ profile: Profile.Security, tag: SecurityTag.WeaveCertificate }, fields);
  const sig = ecdsaSign(signingCurveId, 'sha256', tbsCertificate(cert), signingKey);
  fields.push(tlv.struct(12, [tlv.bytes(1, sig.r), tlv.bytes(2, sig.s)]));
  return cert;
}

export const KeyUsage = { DigitalSignature: 0x01, KeyEncipherment: 0x04, KeyCertSign: 0x20, CRLSign: 0x40 } as const;
