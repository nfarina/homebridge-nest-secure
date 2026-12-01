/**
 * Generate the service identity (PKI) the plugin and the Guard use, in the directory layout NSR's
 * create_owner_pki_v2.py writes (so either works with identityDir):
 *
 *   ca.weave / ca.key.weave                  self-signed Weave CA (WeaveCAId)
 *   <role>.weave / <role>.key.weave          service endpoint certs signed by the CA (WeaveServiceEndpointId)
 *   access-token.cert / access-token.key.weave   self-signed client cert the Guard trusts via the service config
 *
 * Field choices mirror OpenWeave's weave tool (gen-ca-cert, gen-service-endpoint-cert, gen-general-cert):
 * secp224r1, ECDSA-SHA256, critical BasicConstraints/KeyUsage/ExtendedKeyUsage, key ids = last 8 bytes
 * of SHA-1 of the public key.
 */
import { createECDH, randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { CurveId, Profile, SecurityTag, ServiceEndpoint } from '../weave/constants';
import { ecPrivateKey } from '../weave/crypto';
import { Attr, keyIdFor, KeyUsage, makeCertificate } from '../weave/x509';
import { encode, tlv, type TlvElement } from '../weave/tlv';

export const ENDPOINT_ROLES: Record<string, bigint> = {
  directory: ServiceEndpoint.Directory,
  tunnel: ServiceEndpoint.Tunnel,
  router: ServiceEndpoint.Router,
  pairing: ServiceEndpoint.Pairing,
  wdm: ServiceEndpoint.Wdm,
  timesync: ServiceEndpoint.TimeSync,
};

interface KeyPair {
  scalar: Buffer;
  point: Buffer;
}

function newKey(): KeyPair {
  const ecdh = createECDH('secp224r1');
  const point = ecdh.generateKeys(undefined, 'uncompressed');
  return { scalar: ecdh.getPrivateKey(), point };
}

export function encodePrivateKey(k: KeyPair, curveId = CurveId.secp224r1): Buffer {
  return Buffer.from(
    encode(
      tlv.struct({ profile: Profile.Security, tag: SecurityTag.EllipticCurvePrivateKey }, [
        tlv.uint(1, curveId),
        tlv.bytes(2, k.scalar),
        tlv.bytes(3, k.point),
      ]),
    ),
  );
}

export interface GeneratedIdentity {
  ca: { cert: TlvElement; key: KeyPair; id: bigint };
  files: Record<string, Buffer>;
}

export interface IdentityOptions {
  caId?: bigint;
  accessTokenName?: string;
  notBefore?: Date;
  notAfter?: Date;
}

/** Build everything in memory (see writeIdentity to save it). */
export function generateIdentity(opts: IdentityOptions = {}): GeneratedIdentity {
  const notBefore = opts.notBefore ?? new Date(Date.UTC(2020, 0, 1));
  const notAfter = opts.notAfter ?? new Date(Date.UTC(2049, 11, 31, 23, 59, 59)); // < 2050: UTCTime
  const caId = opts.caId ?? BigInt('0x' + randomBytes(8).toString('hex')) & 0x7fffffffffffffffn;
  const curveId = CurveId.secp224r1;

  const caKey = newKey();
  const caSigner = ecPrivateKey(curveId, caKey.scalar, caKey.point);
  const caKeyId = keyIdFor(caKey.point);
  const ca = makeCertificate(
    {
      issuer: { attr: Attr.WeaveCAId, id: caId },
      subject: { attr: Attr.WeaveCAId, id: caId },
      curveId,
      publicPoint: caKey.point,
      notBefore,
      notAfter,
      isCA: true,
      keyUsage: KeyUsage.KeyCertSign | KeyUsage.CRLSign,
      subjectKeyId: caKeyId,
      authorityKeyId: caKeyId,
    },
    caSigner,
    curveId,
  );
  const files: Record<string, Buffer> = {
    'ca.weave': Buffer.from(encode(ca)),
    'ca.key.weave': encodePrivateKey(caKey),
  };

  for (const [role, id] of Object.entries(ENDPOINT_ROLES)) {
    const k = newKey();
    const cert = makeCertificate(
      {
        issuer: { attr: Attr.WeaveCAId, id: caId },
        subject: { attr: Attr.WeaveServiceEndpointId, id },
        curveId,
        publicPoint: k.point,
        notBefore,
        notAfter,
        isCA: false,
        keyUsage: KeyUsage.DigitalSignature | KeyUsage.KeyEncipherment,
        keyPurposes: [2, 1],
        subjectKeyId: keyIdFor(k.point),
        authorityKeyId: caKeyId,
      },
      caSigner,
      curveId,
    );
    files[`${role}.weave`] = Buffer.from(encode(cert));
    files[`${role}.key.weave`] = encodePrivateKey(k);
  }

  const atKey = newKey();
  const atName = opts.accessTokenName ?? 'homebridge-nest-secure';
  const atKeyId = keyIdFor(atKey.point);
  const at = makeCertificate(
    {
      issuer: { attr: Attr.CommonName, id: atName },
      subject: { attr: Attr.CommonName, id: atName },
      curveId,
      publicPoint: atKey.point,
      notBefore,
      notAfter,
      isCA: false,
      keyUsage: KeyUsage.DigitalSignature | KeyUsage.KeyEncipherment,
      keyPurposes: [2, 1],
      subjectKeyId: atKeyId,
      authorityKeyId: atKeyId,
    },
    ecPrivateKey(curveId, atKey.scalar, atKey.point),
    curveId,
  );
  files['access-token.cert'] = Buffer.from(encode(at));
  files['access-token.key.weave'] = encodePrivateKey(atKey);
  return { ca: { cert: ca, key: caKey, id: caId }, files };
}

/** Write a generated identity; refuses to overwrite an existing CA. Private keys are mode 600. */
export function writeIdentity(dir: string, id: GeneratedIdentity): void {
  if (existsSync(join(dir, 'ca.key.weave'))) throw new Error(`${dir} already contains an identity (ca.key.weave)`);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  for (const [name, data] of Object.entries(id.files)) {
    const path = join(dir, name);
    writeFileSync(path, data, { mode: name.includes('key') ? 0o600 : 0o644 });
    chmodSync(path, name.includes('key') ? 0o600 : 0o644);
  }
}

/** A device certificate signed by the CA: only for tests (real Guards carry Nest-issued device certs). */
export function makeTestDeviceCertificate(id: GeneratedIdentity, deviceId: bigint): { cert: Buffer; key: Buffer } {
  const k = newKey();
  const cert = makeCertificate(
    {
      issuer: { attr: Attr.WeaveCAId, id: id.ca.id },
      subject: { attr: Attr.WeaveDeviceId, id: deviceId },
      curveId: CurveId.secp224r1,
      publicPoint: k.point,
      notBefore: new Date(Date.UTC(2020, 0, 1)),
      notAfter: new Date(Date.UTC(2049, 11, 31, 23, 59, 59)),
      isCA: false,
      keyUsage: KeyUsage.DigitalSignature | KeyUsage.KeyEncipherment,
      keyPurposes: [2, 1],
      subjectKeyId: keyIdFor(k.point),
      authorityKeyId: keyIdFor(id.ca.key.point),
    },
    ecPrivateKey(CurveId.secp224r1, id.ca.key.scalar, id.ca.key.point),
    CurveId.secp224r1,
  );
  return { cert: Buffer.from(encode(cert)), key: encodePrivateKey(k) };
}
