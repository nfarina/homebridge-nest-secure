import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { decode } from '../weave/tlv';
import { decodePairDeviceToAccount, encodeRegisterServicePairAccount, encodeServiceConfig } from './provisioning';

const ID = join(__dirname, '../../reference/nsr-data/service-identity-v2');

test('service config matches the one OpenWeave\'s weave tool wrote (needs reference/ data)', { skip: !existsSync(ID) }, () => {
  const ca = decode(readFileSync(join(ID, 'ca.weave')));
  const at = decode(readFileSync(join(ID, 'access-token.cert')));
  const ours = encodeServiceConfig([ca, at], '192.168.1.74', 11096);
  assert.equal(ours.toString('hex'), readFileSync(join(ID, 'service-config.weave')).toString('hex'));
});

test('RegisterServicePairAccount layout matches NSR (lengths, service id, fields)', () => {
  const p = encodeRegisterServicePairAccount(0x18b4300100000001n, 'my-home', Buffer.from('d5000102', 'hex'), Buffer.from('tok-123456'));
  assert.equal(p.readUInt16LE(0), 7);
  assert.equal(p.readUInt16LE(2), 4);
  assert.equal(p.readUInt16LE(4), 10);
  assert.equal(p.readUInt16LE(6), 0);
  assert.equal(p.readBigUInt64LE(8), 0x18b4300100000001n);
  assert.equal(p.subarray(16).toString('latin1'), 'my-home' + Buffer.from('d5000102', 'hex').toString('latin1') + 'tok-123456');
});

test('PairDeviceToAccount decodes', () => {
  const head = Buffer.alloc(24);
  head.writeUInt16LE(4, 0);
  head.writeUInt16LE(3, 2);
  head.writeBigUInt64LE(0x18b4300100000001n, 8);
  head.writeBigUInt64LE(0x443a02bd78817726n, 16);
  const m = decodePairDeviceToAccount(Buffer.concat([head, Buffer.from('homeabc')]));
  assert.equal(m.accountId, 'home');
  assert.equal(m.pairingToken.toString(), 'abc');
  assert.equal(m.fabricId, 0x443a02bd78817726n);
});
