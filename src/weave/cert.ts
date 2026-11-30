/**
 * Weave certificates and EC private keys in TLV form (WeaveCert.cpp, WeavePrivateKey.cpp).
 *
 * Only what CASE needs: subject node id, curve and public key, and verifying a CASE signature
 * with it. Certificate chain validation is not implemented yet: the peer is authenticated by
 * its signature plus an allowlist of node ids.
 */
import type { KeyObject } from 'node:crypto';
import { Profile, SecurityTag } from './constants';
import { ecPrivateKey, ecPublicKey } from './crypto';
import { asBigInt, asNumber, decode, field, type TlvElement } from './tlv';

// Certificate field context tags (WeaveSecurity.h)
const CertTag = {
  SerialNumber: 1,
  SignatureAlgorithm: 2,
  Issuer: 3,
  NotBefore: 4,
  NotAfter: 5,
  Subject: 6,
  PublicKeyAlgorithm: 7,
  EllipticCurveIdentifier: 8,
  EllipticCurvePublicKey: 10,
} as const;

export interface WeaveCertificate {
  /** The certificate TLV element (any outer tag). */
  element: TlvElement;
  /** First attribute of the subject DN: the node/endpoint/CA id for Weave certs. */
  subjectId: bigint | undefined;
  curveId: number;
  publicPoint: Uint8Array;
  publicKey: KeyObject;
}

export function parseCertificate(element: TlvElement): WeaveCertificate {
  if (element.type !== 'struct') throw new Error('certificate is not a TLV structure');
  const curveId = asNumber(field(element, CertTag.EllipticCurveIdentifier));
  const pub = field(element, CertTag.EllipticCurvePublicKey);
  if (curveId === undefined || pub?.type !== 'bytes') throw new Error('certificate has no EC public key');
  const subject = field(element, CertTag.Subject);
  const firstAttr = subject && subject.type === 'path' ? subject.value[0] : undefined;
  return {
    element,
    subjectId: asBigInt(firstAttr),
    curveId,
    publicPoint: pub.value,
    publicKey: ecPublicKey(curveId, pub.value),
  };
}

export function parseCertificateBytes(bytes: Uint8Array): WeaveCertificate {
  return parseCertificate(decode(bytes, { implicitProfile: Profile.Security }));
}

export interface WeavePrivateKey {
  curveId: number;
  key: KeyObject;
  publicPoint?: Uint8Array;
}

/** Decode an EllipticCurvePrivateKey structure ({1: curve id, 2: private key, 3: public key}). */
export function parsePrivateKeyBytes(bytes: Uint8Array): WeavePrivateKey {
  const el = decode(bytes, { implicitProfile: Profile.Security });
  const tag = el.tag;
  if (el.type !== 'struct' || tag === null || typeof tag === 'number' || tag.tag !== SecurityTag.EllipticCurvePrivateKey) {
    throw new Error('not a Weave EllipticCurvePrivateKey structure');
  }
  const curveId = asNumber(field(el, 1));
  const priv = field(el, 2);
  const pub = field(el, 3);
  if (curveId === undefined || priv?.type !== 'bytes') throw new Error('private key missing curve or scalar');
  const publicPoint = pub?.type === 'bytes' ? pub.value : undefined;
  return { curveId, key: ecPrivateKey(curveId, priv.value, publicPoint), publicPoint };
}

/** Local CASE identity for one service endpoint: its certificate (raw TLV) and private key. */
export interface EndpointCredentials {
  certificate: TlvElement;
  privateKey: WeavePrivateKey;
}

export function loadEndpointCredentials(certBytes: Uint8Array, keyBytes: Uint8Array): EndpointCredentials {
  const certificate = decode(certBytes, { implicitProfile: Profile.Security });
  parseCertificate(certificate); // validate shape
  return { certificate, privateKey: parsePrivateKeyBytes(keyBytes) };
}
