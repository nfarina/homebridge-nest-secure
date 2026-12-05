import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createECDH } from 'node:crypto';
import { CASEConfig, CurveId, Profile, SecurityTag } from './constants';
import { CaseError, CaseInitiator, CaseResponder } from './case';
import { loadEndpointCredentials, type EndpointCredentials } from './cert';
import { encode, tlv } from './tlv';
import { decodeHeader, EncryptionType, encodeMessage, openMessage, ExchangeFlag } from './message';

/** Minimal Weave-shaped certificate and key: enough fields for our parser (no CA signature). */
function makeCreds(nodeId: bigint, curveName = 'secp224r1', curveId: number = CurveId.secp224r1): EndpointCredentials {
  const ecdh = createECDH(curveName);
  ecdh.generateKeys();
  const pub = ecdh.getPublicKey(undefined, 'uncompressed');
  const cert = tlv.struct({ profile: Profile.Security, tag: SecurityTag.WeaveCertificate }, [
    tlv.path(6, [tlv.uint(18, nodeId)]),
    tlv.uint(7, 2),
    tlv.uint(8, curveId),
    tlv.bytes(10, pub),
  ]);
  const key = tlv.struct({ profile: Profile.Security, tag: SecurityTag.EllipticCurvePrivateKey }, [
    tlv.uint(1, curveId),
    tlv.bytes(2, ecdh.getPrivateKey()),
    tlv.bytes(3, pub),
  ]);
  return loadEndpointCredentials(encode(cert), encode(key));
}

const GUARD = 0x18b4300000123456n;
const DIRECTORY = 0x18b4300200000001n;

for (const [name, config] of [
  ['Config1 (SHA-1)', CASEConfig.Config1],
  ['Config2 (SHA-256)', CASEConfig.Config2],
] as const) {
  for (const [curveName, curveId] of [
    ['secp224r1', CurveId.secp224r1],
    ['prime256v1', CurveId.prime256v1],
  ] as const) {
    test(`CASE initiator ↔ responder agree on keys: ${name}, ${curveName}`, () => {
      const guard = makeCreds(GUARD, curveName, curveId);
      const directory = makeCreds(DIRECTORY, curveName, curveId);
      const init = new CaseInitiator({ credentials: guard, localNodeId: GUARD, peerNodeId: DIRECTORY, config, curveId });
      const resp = new CaseResponder({ credentials: directory, localNodeId: DIRECTORY, peerNodeId: GUARD });

      const confirm = init.processBeginSessionResponse(resp.processBeginSessionRequest(init.beginSessionRequest()));
      const rs = resp.processInitiatorKeyConfirm(confirm);
      const is = init.session!;
      assert.equal(rs.keyId, is.keyId);
      assert.deepEqual(Buffer.from(rs.keys.dataKey), Buffer.from(is.keys.dataKey));
      assert.deepEqual(Buffer.from(rs.keys.integrityKey), Buffer.from(is.keys.integrityKey));
      assert.equal(rs.peerCertificate.subjectId, GUARD);
      assert.equal(is.peerCertificate.subjectId, DIRECTORY);

      // An encrypted message from the Guard opens with the responder's keys.
      for (const version of [1, 2] as const) {
        const wire = encodeMessage(
          {
            version,
            messageId: 7,
            sourceNodeId: GUARD,
            destNodeId: DIRECTORY,
            encryptionType: EncryptionType.AES128CTRSHA1,
            keyId: is.keyId,
            exchangeFlags: ExchangeFlag.Initiator,
            messageType: 0,
            exchangeId: 0x1234,
            profileId: Profile.ServiceDirectory,
            payload: Buffer.from('query'),
          },
          { localNodeId: GUARD, peerNodeId: DIRECTORY },
          is.keys,
        );
        const opened = openMessage(decodeHeader(wire), { localNodeId: DIRECTORY, peerNodeId: GUARD }, rs.keys);
        assert.equal(Buffer.from(opened.payload).toString(), 'query');
        assert.equal(opened.profileId, Profile.ServiceDirectory);
      }
    });
  }
}

test('CASE rejects a tampered request signature and a wrong key confirmation', () => {
  const guard = makeCreds(GUARD);
  const directory = makeCreds(DIRECTORY);
  const req = new CaseInitiator({ credentials: guard, localNodeId: GUARD, peerNodeId: DIRECTORY }).beginSessionRequest();
  const tampered = Buffer.from(req);
  tampered[20] ^= 1; // inside the ECDH public key, which is signed
  assert.throws(
    () => new CaseResponder({ credentials: directory, localNodeId: DIRECTORY, peerNodeId: GUARD }).processBeginSessionRequest(tampered),
    CaseError,
  );

  const resp = new CaseResponder({ credentials: directory, localNodeId: DIRECTORY, peerNodeId: GUARD });
  resp.processBeginSessionRequest(req);
  assert.throws(() => resp.processInitiatorKeyConfirm(Buffer.alloc(32)), CaseError);
});

test('message integrity failure is detected', () => {
  const keys = { dataKey: Buffer.alloc(16, 1), integrityKey: Buffer.alloc(20, 2) };
  const wire = encodeMessage(
    {
      version: 1,
      messageId: 1,
      sourceNodeId: GUARD,
      destNodeId: DIRECTORY,
      encryptionType: EncryptionType.AES128CTRSHA1,
      keyId: 0x2001,
      exchangeFlags: 0,
      messageType: 1,
      exchangeId: 1,
      profileId: 0,
      payload: Buffer.from('x'),
    },
    { localNodeId: GUARD, peerNodeId: DIRECTORY },
    keys,
  );
  wire[wire.length - 1] ^= 1;
  assert.throws(() => openMessage(decodeHeader(wire), { localNodeId: DIRECTORY, peerNodeId: GUARD }, keys), /integrity/);
});
