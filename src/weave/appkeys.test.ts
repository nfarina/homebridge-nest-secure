import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { deriveAppKey, deriveClientRootKey, deriveIntermediateKey, encryptPasscodeConfig2, KeyId } from './appkeys';

// Vectors from OpenWeave src/test-apps/TestGroupKeyStore.cpp and TestPasscodeEnc.cpp
// (scripts/extract-openweave-vectors.py).
const v: Record<string, string | number> = JSON.parse(readFileSync(join(__dirname, '../../test/fixtures/openweave-appkeys.json'), 'utf8'));
const hex = (name: string) => Buffer.from(v[name] as string, 'hex');

test('client root key from fabric secret (OpenWeave vector)', () => {
  assert.equal(deriveClientRootKey(hex('sFabricSecret')).toString('hex'), v.sClientRootKey);
});

test('passcode key ids match OpenWeave', () => {
  const rotating = KeyId.rotating(KeyId.ClientRootKey, KeyId.epoch(0), KeyId.groupMaster(4));
  assert.equal(rotating, hex('sWeaveEncryptedPasscodeConfig2_Rotating').readUInt32LE(1));
  assert.equal(KeyId.static(KeyId.ClientRootKey, KeyId.groupMaster(4)), hex('sWeaveEncryptedPasscodeConfig2_Static').readUInt32LE(1));
  // The key id NSR used against the real Guard: client root, epoch 1, master key 1.
  assert.equal(KeyId.rotating(KeyId.ClientRootKey, KeyId.epoch(1), KeyId.groupMaster(1)), 0x5481);
});

test('passcode fingerprint and encryption keys (OpenWeave vectors)', () => {
  const root = deriveClientRootKey(hex('sFabricSecret'));
  const master = hex('sAppGroupMasterKey4_Key');
  const fp = deriveAppKey(root, master, Buffer.alloc(0), Buffer.from('d1a1d96c', 'hex'), 20);
  assert.equal(fp.toString('hex'), v.sPasscodeFingerprintKey_CRK_G4);

  const nonce = Buffer.alloc(4);
  nonce.writeUInt32LE(v.sPasscodeEncryptionKeyNonce as number);
  const inter = deriveIntermediateKey(root, hex('sEpochKey0_Key'));
  const encAuth = deriveAppKey(inter, master, nonce, Buffer.from('1a655d9602', 'hex'), 36);
  assert.equal(encAuth.toString('hex'), (v.sPasscodeEncRotatingKey_CRK_E0_G4 as string).slice(0, 72));
});

test('Passcode Config2 encryption, rotating key (OpenWeave vector)', () => {
  const keyId = KeyId.rotating(KeyId.ClientRootKey, KeyId.epoch(0), KeyId.groupMaster(4));
  const enc = encryptPasscodeConfig2(keyId, v.sPasscodeEncryptionKeyNonce as number, hex('sWeavePasscode'), {
    fabricSecret: hex('sFabricSecret'),
    epochKey: hex('sEpochKey0_Key'),
    masterKey: hex('sAppGroupMasterKey4_Key'),
  });
  assert.equal(enc.toString('hex'), v.sWeaveEncryptedPasscodeConfig2_Rotating);
});
