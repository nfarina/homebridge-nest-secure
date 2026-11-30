/**
 * CASE: Certificate Authenticated Session Establishment (WeaveCASEEngine.cpp, WeaveCASEMessages.cpp).
 *
 * BeginSessionRequest  = head ‖ ECDH public key ‖ cert info ‖ payload ‖ signature
 *   head: control (enc type | 0x80 key-confirm) · alt config count · alt curve count · ECDH key len ·
 *         cert info len LE16 · payload len LE16 · config LE32 · curve LE32 · session key id LE16 ·
 *         alt configs LE32[] · alt curves LE32[]
 * BeginSessionResponse = head ‖ ECDH public key ‖ cert info ‖ payload ‖ signature ‖ key-confirm hash
 *   head: control (key-confirm hash len: 0x80 = 20, 0x40 = 32) · ECDH key len · cert info len LE16 · payload len LE16
 * InitiatorKeyConfirm  = H(kck)
 *
 * signature = TLV struct Security:8 {1: r, 2: s} over hash(all preceding bytes of the message)
 * keys      = HKDF(salt = H(request signed part) ‖ H(response signed part), ikm = ECDH x-coordinate)
 *             → data key (16) ‖ integrity key (20) ‖ key-confirm key (hash len)
 * responder key confirm = H(H(kck)), initiator key confirm = H(kck).  H/HKDF: SHA-1 (Config1) or SHA-256 (Config2).
 */
import { randomInt } from 'node:crypto';
import { CASEConfig, CurveId, Profile, SecurityStatus, SecurityTag } from './constants';
import {
  caseHashName,
  constantTimeEqual,
  ecdsaSign,
  ecdsaVerify,
  hash,
  hashLength,
  hkdf,
  isSupportedCurve,
  newEphemeralKey,
  type EphemeralKey,
  type HashName,
} from './crypto';
import { parseCertificate, type EndpointCredentials, type WeaveCertificate } from './cert';
import { EncryptionType, type SessionKeys } from './message';
import { decode, encode, field, tlv, type TlvElement } from './tlv';

const SECURITY_IMPLICIT = { implicitProfile: Profile.Security };
const CERT_INFO_TAG = { profile: Profile.Security, tag: SecurityTag.CASECertificateInformation };
const SIGNATURE_TAG = { profile: Profile.Security, tag: SecurityTag.CASESignature };
const CertInfoTag = { EntityCertificate: 1, EntityCertificateRef: 2, RelatedCertificates: 3, TrustAnchors: 4 } as const;

export class CaseError extends Error {
  constructor(
    message: string,
    /** Security profile status code to report to the peer. */
    readonly statusCode: number = SecurityStatus.AuthenticationFailed,
  ) {
    super(message);
  }
}

export interface CaseSession {
  keyId: number;
  peerNodeId: bigint;
  localNodeId: bigint;
  config: number;
  keys: SessionKeys;
  peerCertificate: WeaveCertificate;
}

/** Throw to reject the peer's (signature-verified) certificate. */
export type PeerVerifier = (cert: WeaveCertificate, peerNodeId: bigint) => void;

function isSessionKeyId(keyId: number): boolean {
  return (keyId & 0xf000) === 0x2000;
}

export function newSessionKeyId(): number {
  return 0x2000 | randomInt(1, 0x1000);
}

function encodeCertInfo(creds: EndpointCredentials): Buffer {
  const entity: TlvElement = { ...creds.certificate, tag: CertInfoTag.EntityCertificate };
  return Buffer.from(encode(tlv.struct(CERT_INFO_TAG, [entity]), SECURITY_IMPLICIT));
}

function decodeCertInfo(bytes: Uint8Array): WeaveCertificate {
  let el: TlvElement;
  try {
    el = decode(bytes, SECURITY_IMPLICIT);
  } catch (e) {
    throw new CaseError(`bad certificate info: ${(e as Error).message}`, SecurityStatus.UnsupportedCertificate);
  }
  const tag = el.tag;
  if (el.type !== 'struct' || tag === null || typeof tag === 'number' || tag.tag !== SecurityTag.CASECertificateInformation) {
    throw new CaseError('certificate info is not a CASECertificateInformation structure', SecurityStatus.UnsupportedCertificate);
  }
  if (field(el, CertInfoTag.EntityCertificateRef)) {
    throw new CaseError('certificate references are not supported', SecurityStatus.UnsupportedCertificate);
  }
  const entity = field(el, CertInfoTag.EntityCertificate);
  if (!entity) throw new CaseError('peer sent no entity certificate', SecurityStatus.UnsupportedCertificate);
  try {
    return parseCertificate(entity);
  } catch (e) {
    throw new CaseError(`bad entity certificate: ${(e as Error).message}`, SecurityStatus.UnsupportedCertificate);
  }
}

function encodeSignature(creds: EndpointCredentials, h: HashName, signed: Uint8Array): Buffer {
  const { curveId, key } = creds.privateKey;
  const sig = ecdsaSign(curveId, h, signed, key);
  return Buffer.from(encode(tlv.struct(SIGNATURE_TAG, [tlv.bytes(1, sig.r), tlv.bytes(2, sig.s)]), SECURITY_IMPLICIT));
}

function verifySignature(cert: WeaveCertificate, h: HashName, signed: Uint8Array, sigBytes: Uint8Array): void {
  let sig: TlvElement;
  try {
    sig = decode(sigBytes, SECURITY_IMPLICIT);
  } catch (e) {
    throw new CaseError(`bad signature encoding: ${(e as Error).message}`);
  }
  const r = field(sig, 1);
  const s = field(sig, 2);
  if (r?.type !== 'bytes' || s?.type !== 'bytes') throw new CaseError('signature missing r/s');
  if (!ecdsaVerify(cert.curveId, h, signed, cert.publicKey, { r: r.value, s: s.value })) {
    throw new CaseError('CASE signature verification failed');
  }
}

function deriveKeys(h: HashName, shared: Buffer, reqHash: Buffer, respHash: Buffer) {
  const hl = hashLength(h);
  const okm = hkdf(h, shared, Buffer.concat([reqHash, respHash]), 16 + 20 + hl);
  const kck = okm.subarray(36, 36 + hl);
  const initiatorConfirm = hash(h, kck);
  return {
    keys: { dataKey: okm.subarray(0, 16), integrityKey: okm.subarray(16, 36) } as SessionKeys,
    initiatorConfirm,
    responderConfirm: hash(h, initiatorConfirm),
  };
}

interface ParsedRequest {
  keyConfirm: boolean;
  encryptionType: number;
  config: number;
  altConfigs: number[];
  curveId: number;
  altCurves: number[];
  keyId: number;
  ecdhKey: Buffer;
  certInfo: Buffer;
  signedPart: Buffer;
  signature: Buffer;
}

function parseRequest(msg: Buffer): ParsedRequest {
  if (msg.length <= 18) throw new CaseError('BeginSessionRequest truncated');
  const control = msg[0];
  if (control & ~0x8f) throw new CaseError('BeginSessionRequest has reserved control bits set');
  const altConfigCount = msg[1];
  const altCurveCount = msg[2];
  if (altConfigCount > 4 || altCurveCount > 4) throw new CaseError('too many alternate configs/curves');
  const keyLen = msg[3];
  const certInfoLen = msg.readUInt16LE(4);
  const payloadLen = msg.readUInt16LE(6);
  const head = 18 + 4 * (altConfigCount + altCurveCount);
  const signedLen = head + keyLen + certInfoLen + payloadLen;
  if (msg.length <= signedLen) throw new CaseError('BeginSessionRequest shorter than its declared fields');
  let p = 18;
  const altConfigs: number[] = [];
  for (let i = 0; i < altConfigCount; i++, p += 4) altConfigs.push(msg.readUInt32LE(p));
  const altCurves: number[] = [];
  for (let i = 0; i < altCurveCount; i++, p += 4) altCurves.push(msg.readUInt32LE(p));
  return {
    keyConfirm: (control & 0x80) !== 0,
    encryptionType: control & 0x0f,
    config: msg.readUInt32LE(8),
    altConfigs,
    curveId: msg.readUInt32LE(12),
    altCurves,
    keyId: msg.readUInt16LE(16),
    ecdhKey: msg.subarray(head, head + keyLen),
    certInfo: msg.subarray(head + keyLen, head + keyLen + certInfoLen),
    signedPart: msg.subarray(0, signedLen),
    signature: msg.subarray(signedLen),
  };
}

// ---------------------------------------------------------------------------
// Responder (what the Guard talks to)
// ---------------------------------------------------------------------------

export interface ResponderOptions {
  credentials: EndpointCredentials;
  localNodeId: bigint;
  peerNodeId: bigint;
  verifyPeer?: PeerVerifier;
}

export class CaseResponder {
  private pending?: { session: Omit<CaseSession, 'keys'>; keys: SessionKeys; initiatorConfirm: Buffer };

  constructor(private readonly opts: ResponderOptions) {}

  /** Returns the BeginSessionResponse payload. Throws CaseError on rejection. */
  processBeginSessionRequest(payload: Uint8Array): Buffer {
    const req = parseRequest(Buffer.from(payload));
    // OpenWeave responders accept Config1 and Config2 as proposed; we never need a Reconfigure.
    if (req.config !== CASEConfig.Config1 && req.config !== CASEConfig.Config2) {
      throw new CaseError(`unsupported CASE config 0x${req.config.toString(16)}`, SecurityStatus.UnsupportedCASEConfiguration);
    }
    if (!isSupportedCurve(req.curveId)) {
      throw new CaseError(`unsupported ECDH curve 0x${req.curveId.toString(16)}`, SecurityStatus.UnsupportedCASEConfiguration);
    }
    if (req.encryptionType !== EncryptionType.AES128CTRSHA1) throw new CaseError('unsupported session encryption type');
    if (!isSessionKeyId(req.keyId)) throw new CaseError(`key id 0x${req.keyId.toString(16)} is not a session key`);

    const h = caseHashName(req.config);
    const peerCert = decodeCertInfo(req.certInfo);
    verifySignature(peerCert, h, req.signedPart, req.signature);
    this.opts.verifyPeer?.(peerCert, this.opts.peerNodeId);
    const reqHash = hash(h, req.signedPart);

    // Responder always requires key confirmation (WeaveSecurityMgr sets SetResponderRequiresKeyConfirm).
    const eph: EphemeralKey = newEphemeralKey(req.curveId);
    const certInfo = encodeCertInfo(this.opts.credentials);
    const head = Buffer.alloc(6);
    head[0] = hashLength(h) === 20 ? 0x80 : 0x40;
    head[1] = eph.publicPoint.length;
    head.writeUInt16LE(certInfo.length, 2);
    head.writeUInt16LE(0, 4); // no payload
    const signedPart = Buffer.concat([head, eph.publicPoint, certInfo]);
    const signature = encodeSignature(this.opts.credentials, h, signedPart);

    const { keys, initiatorConfirm, responderConfirm } = deriveKeys(h, eph.sharedSecret(req.ecdhKey), reqHash, hash(h, signedPart));
    this.pending = {
      session: { keyId: req.keyId, peerNodeId: this.opts.peerNodeId, localNodeId: this.opts.localNodeId, config: req.config, peerCertificate: peerCert },
      keys,
      initiatorConfirm,
    };
    return Buffer.concat([signedPart, signature, responderConfirm]);
  }

  /** Returns the established session. Throws CaseError if the initiator's key confirmation is wrong. */
  processInitiatorKeyConfirm(payload: Uint8Array): CaseSession {
    if (!this.pending) throw new CaseError('InitiatorKeyConfirm before BeginSessionRequest');
    if (!constantTimeEqual(Buffer.from(payload), this.pending.initiatorConfirm)) {
      throw new CaseError('initiator key confirmation failed', SecurityStatus.KeyConfirmationFailed);
    }
    const session = { ...this.pending.session, keys: this.pending.keys };
    this.pending = undefined;
    return session;
  }
}

// ---------------------------------------------------------------------------
// Initiator (used to test against real OpenWeave responders; later possibly for enrollment)
// ---------------------------------------------------------------------------

export interface InitiatorOptions {
  credentials: EndpointCredentials;
  localNodeId: bigint;
  peerNodeId: bigint;
  config?: number;
  curveId?: number;
  keyId?: number;
  verifyPeer?: PeerVerifier;
}

export class CaseInitiator {
  readonly keyId: number;
  readonly config: number;
  private eph?: EphemeralKey;
  private reqHash?: Buffer;
  session?: CaseSession;

  constructor(private readonly opts: InitiatorOptions) {
    this.keyId = opts.keyId ?? newSessionKeyId();
    this.config = opts.config ?? CASEConfig.Config2;
  }

  beginSessionRequest(): Buffer {
    const curveId = this.opts.curveId ?? CurveId.secp224r1;
    const h = caseHashName(this.config);
    this.eph = newEphemeralKey(curveId);
    const certInfo = encodeCertInfo(this.opts.credentials);
    const head = Buffer.alloc(18);
    head[0] = EncryptionType.AES128CTRSHA1 | 0x80; // request key confirmation
    head[1] = 0; // alternate configs
    head[2] = 0; // alternate curves
    head[3] = this.eph.publicPoint.length;
    head.writeUInt16LE(certInfo.length, 4);
    head.writeUInt16LE(0, 6);
    head.writeUInt32LE(this.config, 8);
    head.writeUInt32LE(curveId, 12);
    head.writeUInt16LE(this.keyId, 16);
    const signedPart = Buffer.concat([head, this.eph.publicPoint, certInfo]);
    this.reqHash = hash(h, signedPart);
    return Buffer.concat([signedPart, encodeSignature(this.opts.credentials, h, signedPart)]);
  }

  /** Returns the InitiatorKeyConfirm payload; `session` is set afterwards. */
  processBeginSessionResponse(payload: Uint8Array): Buffer {
    if (!this.eph || !this.reqHash) throw new CaseError('response before request');
    const msg = Buffer.from(payload);
    if (msg.length <= 6) throw new CaseError('BeginSessionResponse truncated');
    const control = msg[0];
    if (control & ~0xc0) throw new CaseError('BeginSessionResponse has reserved control bits set');
    const confirmLen = { 0x00: 0, 0x80: 20, 0x40: 32 }[control & 0xc0];
    if (confirmLen === undefined) throw new CaseError('bad key confirmation length');
    const h = caseHashName(this.config);
    if (confirmLen !== hashLength(h)) throw new CaseError('responder did not perform key confirmation');
    const keyLen = msg[1];
    const certInfoLen = msg.readUInt16LE(2);
    const payloadLen = msg.readUInt16LE(4);
    const signedLen = 6 + keyLen + certInfoLen + payloadLen;
    if (msg.length <= signedLen + confirmLen) throw new CaseError('BeginSessionResponse shorter than its declared fields');
    const ecdhKey = msg.subarray(6, 6 + keyLen);
    const certInfo = msg.subarray(6 + keyLen, 6 + keyLen + certInfoLen);
    const signedPart = msg.subarray(0, signedLen);
    const signature = msg.subarray(signedLen, msg.length - confirmLen);
    const responderConfirm = msg.subarray(msg.length - confirmLen);

    const peerCert = decodeCertInfo(certInfo);
    verifySignature(peerCert, h, signedPart, signature);
    this.opts.verifyPeer?.(peerCert, this.opts.peerNodeId);

    const derived = deriveKeys(h, this.eph.sharedSecret(ecdhKey), this.reqHash, hash(h, signedPart));
    if (!constantTimeEqual(responderConfirm, derived.responderConfirm)) {
      throw new CaseError('responder key confirmation failed', SecurityStatus.KeyConfirmationFailed);
    }
    this.session = {
      keyId: this.keyId,
      peerNodeId: this.opts.peerNodeId,
      localNodeId: this.opts.localNodeId,
      config: this.config,
      keys: derived.keys,
      peerCertificate: peerCert,
    };
    return derived.initiatorConfirm;
  }
}
