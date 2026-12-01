/**
 * Service provisioning (profile 0x0F, ServiceProvisioning.cpp) and the service config the Guard stores.
 *
 *   ServiceConfig = ServiceProvisioning:1 {1: [trusted certificates…], 2: {1: directory endpoint id, 2: [{1: host, 2: port}]}}
 *   RegisterServicePairAccount (1): acct len · config len · token len · init len (LE16) · service id LE64 · acct · config · token · init
 *   UnregisterService (3): service id LE64
 *   PairDeviceToAccount (102, device → service pairing endpoint):
 *     acct len · token len · init len · device-init len (LE16) · service id LE64 · fabric id LE64 · acct · token · init · device init
 */
import { ServiceEndpoint, WEAVE_PORT } from '../weave/constants';
import { encode, tlv, type TlvElement } from '../weave/tlv';

export const PROFILE_SERVICE_PROVISIONING = 0x0000000f;
export const ProvisioningMsg = { RegisterServicePairAccount: 1, UpdateService: 2, UnregisterService: 3, UnpairDeviceFromAccount: 101, PairDeviceToAccount: 102 } as const;
export const ProvisioningStatus = { ServiceAlreadyRegistered: 2, NoSuchService: 4, PairingServerError: 5 } as const;
/** Nest's service id, as used by NSR (and the Nest app). */
export const NEST_SERVICE_ID = 0x18b4300100000001n;

/** Trusted certificates are certificate TLV structures (any tag; they're re-tagged as array elements). */
export function encodeServiceConfig(trusted: TlvElement[], directoryHost: string, directoryPort = WEAVE_PORT): Buffer {
  return Buffer.from(
    encode(
      tlv.struct({ profile: PROFILE_SERVICE_PROVISIONING, tag: 1 }, [
        tlv.array(1, trusted.map((c) => ({ ...c, tag: null }))),
        tlv.struct(2, [
          tlv.uint(1, ServiceEndpoint.Directory),
          tlv.array(2, [tlv.struct(null, [tlv.utf8(1, directoryHost), tlv.uint(2, directoryPort)])]),
        ]),
      ]),
    ),
  );
}

export function encodeRegisterServicePairAccount(serviceId: bigint, accountId: string, serviceConfig: Uint8Array, pairingToken: Uint8Array): Buffer {
  const acct = Buffer.from(accountId, 'utf8');
  const head = Buffer.alloc(16);
  head.writeUInt16LE(acct.length, 0);
  head.writeUInt16LE(serviceConfig.length, 2);
  head.writeUInt16LE(pairingToken.length, 4);
  head.writeUInt16LE(0, 6);
  head.writeBigUInt64LE(serviceId, 8);
  return Buffer.concat([head, acct, serviceConfig, pairingToken]);
}

/** UpdateService (2): config len LE16 · service id LE64 · config. Re-points an existing registration. */
export function encodeUpdateService(serviceId: bigint, serviceConfig: Uint8Array): Buffer {
  const head = Buffer.alloc(10);
  head.writeUInt16LE(serviceConfig.length, 0);
  head.writeBigUInt64LE(serviceId, 2);
  return Buffer.concat([head, serviceConfig]);
}

export function encodeUnregisterService(serviceId: bigint): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(serviceId);
  return b;
}

export interface PairDeviceToAccount {
  serviceId: bigint;
  fabricId: bigint;
  accountId: string;
  pairingToken: Buffer;
}

export function decodePairDeviceToAccount(payload: Uint8Array): PairDeviceToAccount {
  const b = Buffer.from(payload);
  if (b.length < 24) throw new Error('PairDeviceToAccount truncated');
  const [acct, tok, init, dev] = [0, 2, 4, 6].map((o) => b.readUInt16LE(o));
  if (b.length !== 24 + acct + tok + init + dev) throw new Error('PairDeviceToAccount length mismatch');
  return {
    serviceId: b.readBigUInt64LE(8),
    fabricId: b.readBigUInt64LE(16),
    accountId: b.subarray(24, 24 + acct).toString('utf8'),
    pairingToken: b.subarray(24 + acct, 24 + acct + tok),
  };
}
