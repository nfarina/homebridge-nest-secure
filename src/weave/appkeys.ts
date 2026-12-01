/**
 * Weave application group keys and passcode encryption (WeaveApplicationKeys.cpp, WeavePasscodes.cpp).
 *
 *   client root key  = HKDF-SHA1(ikm = fabric secret,               info = 53E3FFE5, 32 bytes)
 *   intermediate key = HKDF-SHA1(ikm = root key ‖ epoch key,         info = BCAA95AD, 32 bytes)
 *   app key          = HKDF-SHA1(salt, ikm = (intermediate|root) ‖ group master key, info = diversifier)
 *                      rotating keys use the intermediate key, static keys the root key itself
 *
 * Passcode Config2 (41 bytes): config ‖ key id LE32 ‖ nonce LE32 ‖ AES-128-ECB(padded passcode) ‖
 *   HMAC-SHA1(auth key, config ‖ nonce ‖ ciphertext)[0..8] ‖ HMAC-SHA1(fingerprint key, padded passcode)[0..8]
 *   enc ‖ auth key  = app key(rotating key id, salt = nonce LE32, info = 1A655D96 ‖ config, 36 bytes)
 *   fingerprint key = app key(static form of key id, no salt, info = D1A1D96C, 20 bytes)
 */
import { createCipheriv } from 'node:crypto';
import { hkdf, hmacSha1 } from './crypto';

export const KeyId = {
  TypeAppStatic: 0x00004000,
  TypeAppRotating: 0x00005000,
  ClientRootKey: 0x00010400,
  epoch: (n: number) => (0x00021000 | ((n & 0x7) << 7)) >>> 0,
  groupMaster: (n: number) => (0x00030000 | (n & 0x7f)) >>> 0,
  rotating: (rootKeyId: number, epochKeyId: number, masterKeyId: number) =>
    (0x00005000 | (rootKeyId & 0xc00) | (epochKeyId & 0x380) | (masterKeyId & 0x7f)) >>> 0,
  static: (rootKeyId: number, masterKeyId: number) => (0x00004000 | (rootKeyId & 0xc00) | (masterKeyId & 0x7f)) >>> 0,
} as const;

const CLIENT_ROOT_DIVERSIFIER = Buffer.from('53e3ffe5', 'hex');
const INTERMEDIATE_DIVERSIFIER = Buffer.from('bcaa95ad', 'hex');
const PASSCODE_ENC_DIVERSIFIER = Buffer.from('1a655d96', 'hex');
const PASSCODE_FP_DIVERSIFIER = Buffer.from('d1a1d96c', 'hex');
export const PASSCODE_CONFIG2 = 0x02;

export function deriveClientRootKey(fabricSecret: Uint8Array): Buffer {
  if (fabricSecret.length !== 36) throw new RangeError('fabric secret must be 36 bytes');
  return hkdf('sha1', fabricSecret, Buffer.alloc(0), 32, CLIENT_ROOT_DIVERSIFIER);
}

export function deriveIntermediateKey(rootKey: Uint8Array, epochKey: Uint8Array): Buffer {
  return hkdf('sha1', Buffer.concat([rootKey, epochKey]), Buffer.alloc(0), 32, INTERMEDIATE_DIVERSIFIER);
}

export function deriveAppKey(baseKey: Uint8Array, masterKey: Uint8Array, salt: Uint8Array, diversifier: Uint8Array, length: number): Buffer {
  return hkdf('sha1', Buffer.concat([baseKey, masterKey]), salt, length, diversifier);
}

export interface PasscodeKeys {
  fabricSecret: Uint8Array;
  epochKey: Uint8Array;
  masterKey: Uint8Array;
}

/** Encrypt a passcode with Config2 under a rotating client-root key id (e.g. 0x5481). */
export function encryptPasscodeConfig2(keyId: number, nonce: number, passcode: Uint8Array, keys: PasscodeKeys): Buffer {
  if (passcode.length < 1 || passcode.length > 16) throw new RangeError('passcode must be 1–16 bytes');
  if ((keyId & 0x0ffff000) !== KeyId.TypeAppRotating) throw new Error('expected a rotating application key id');
  const root = deriveClientRootKey(keys.fabricSecret);
  const intermediate = deriveIntermediateKey(root, keys.epochKey);

  const nonceLe = Buffer.alloc(4);
  nonceLe.writeUInt32LE(nonce >>> 0);
  const padded = Buffer.alloc(16);
  Buffer.from(passcode).copy(padded);

  const fpKey = deriveAppKey(root, keys.masterKey, Buffer.alloc(0), PASSCODE_FP_DIVERSIFIER, 20);
  const fingerprint = hmacSha1(fpKey, padded).subarray(0, 8);

  const encAuth = deriveAppKey(intermediate, keys.masterKey, nonceLe, Buffer.concat([PASSCODE_ENC_DIVERSIFIER, Buffer.from([PASSCODE_CONFIG2])]), 36);
  const aes = createCipheriv('aes-128-ecb', encAuth.subarray(0, 16), null).setAutoPadding(false);
  const ciphertext = Buffer.concat([aes.update(padded), aes.final()]);
  const config = Buffer.from([PASSCODE_CONFIG2]);
  const authenticator = hmacSha1(encAuth.subarray(16, 36), config, nonceLe, ciphertext).subarray(0, 8);

  const keyIdLe = Buffer.alloc(4);
  keyIdLe.writeUInt32LE(keyId >>> 0);
  return Buffer.concat([config, keyIdLe, nonceLe, ciphertext, authenticator, fingerprint]);
}
