import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { generateIdentity, ENDPOINT_ROLES } from './identity';
import { loadEndpointCredentials, parseCertificate } from '../weave/cert';
import { keyIdFor, tbsCertificate, verifyCertificate } from '../weave/x509';
import { decode, field } from '../weave/tlv';

test('tbsCertificate reproduces what weave-tool signatures cover (needs reference/ data)', { skip: !existsSync(join(__dirname, '../../reference/nsr-data')) }, () => {
  const dir = join(__dirname, '../../reference/nsr-data/service-identity-v2');
  const ca = decode(readFileSync(join(dir, 'ca.weave')));
  const caInfo = parseCertificate(ca);
  assert.ok(verifyCertificate(ca, caInfo.publicKey, caInfo.curveId));
  for (const role of Object.keys(ENDPOINT_ROLES)) assert.ok(verifyCertificate(decode(readFileSync(join(dir, `${role}.weave`))), caInfo.publicKey, caInfo.curveId), role);
  const at = decode(readFileSync(join(dir, 'access-token.cert')));
  const atInfo = parseCertificate(at);
  assert.ok(verifyCertificate(at, atInfo.publicKey, atInfo.curveId));
  // key id method matches the weave tool
  assert.deepEqual(Buffer.from((field(field(ca, 129)!, 2)!.value as Uint8Array)), keyIdFor(caInfo.publicPoint));
});

test('generated identity: every certificate verifies and keys load', () => {
  const id = generateIdentity();
  const ca = decode(id.files['ca.weave']);
  const caInfo = parseCertificate(ca);
  assert.ok(verifyCertificate(ca, caInfo.publicKey, caInfo.curveId), 'CA self-signature');
  for (const [role, ep] of Object.entries(ENDPOINT_ROLES)) {
    const creds = loadEndpointCredentials(id.files[`${role}.weave`], id.files[`${role}.key.weave`]);
    assert.ok(verifyCertificate(creds.certificate, caInfo.publicKey, caInfo.curveId), role);
    assert.equal(parseCertificate(creds.certificate).subjectId, ep);
    // authority key id points at the CA
    assert.deepEqual(Buffer.from(field(field(creds.certificate, 128)!, 2)!.value as Uint8Array), keyIdFor(caInfo.publicPoint));
  }
  const at = loadEndpointCredentials(id.files['access-token.cert'], id.files['access-token.key.weave']);
  const atInfo = parseCertificate(at.certificate);
  assert.ok(verifyCertificate(at.certificate, atInfo.publicKey, atInfo.curveId), 'access token self-signature');
  assert.ok(tbsCertificate(ca).length > 100);
});
