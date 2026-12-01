/**
 * Read the Guard's fabric secret: CASE to the Guard (port 11095) with the service access token,
 * then FabricProvisioning GetFabricConfig. The Guard trusts the access token's certificate because
 * it is part of the service config written at enrollment. (Over PASE the Guard refuses this.)
 */
import { randomInt } from 'node:crypto';
import type { EndpointCredentials } from '../weave/cert';
import { WeaveClient } from '../weave/client';
import { asBigInt, decode, field } from '../weave/tlv';

const FabricProvisioning = { profile: 0x00000005, GetFabricConfig: 3, GetFabricConfigComplete: 4 };
const FABRIC_SECRET_KEY_ID = 0x1001n;

export async function fetchFabricSecret(host: string, guardNodeId: bigint, accessToken: EndpointCredentials): Promise<Buffer> {
  // Like OpenWeave's device manager, any local node id works for an access-token session.
  const local = 0x0000000000000100n | BigInt(randomInt(1, 0xff));
  const client = await WeaveClient.connect(host, 11095, local, guardNodeId);
  try {
    await client.establishCase(accessToken);
    const reply = await client.request(FabricProvisioning.profile, FabricProvisioning.GetFabricConfig, Buffer.alloc(0));
    if (reply.profileId !== FabricProvisioning.profile || reply.messageType !== FabricProvisioning.GetFabricConfigComplete) {
      throw new Error(`unexpected reply profile=0x${reply.profileId.toString(16)} type=${reply.messageType}`);
    }
    const keys = field(decode(reply.payload), 2);
    const entry = keys?.type === 'array' ? keys.value.find((k) => asBigInt(field(k, 1)) === FABRIC_SECRET_KEY_ID) : undefined;
    const data = entry && field(entry, 3);
    const integ = entry && field(entry, 4);
    if (data?.type !== 'bytes' || integ?.type !== 'bytes' || data.value.length !== 16 || integ.value.length !== 20) {
      throw new Error('FabricConfig has no well-formed fabric secret (key 0x1001)');
    }
    return Buffer.concat([data.value, integ.value]);
  } finally {
    client.close();
  }
}
