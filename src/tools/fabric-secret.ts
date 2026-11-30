/**
 * Read the Guard's fabric secret over a CASE session authenticated with the service access token.
 *
 *   node dist/tools/fabric-secret.js <guard ip> <guard node hex> <access-token.cert> <access-token.key.weave> [out file]
 *
 * The access token's certificate is trusted by the Guard because it is included in the service config
 * written at enrollment. The secret is written to [out file] (chmod 600), never printed.
 */
import { readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { randomInt } from 'node:crypto';
import { loadEndpointCredentials } from '../weave/cert';
import { WeaveClient } from '../weave/client';
import { asBigInt, decode, field } from '../weave/tlv';

const FabricProvisioning = { profile: 0x00000005, GetFabricConfig: 3, GetFabricConfigComplete: 4 };
const FABRIC_SECRET_KEY_ID = 0x1001n;

async function main(): Promise<void> {
  const [host, guardHex, certPath, keyPath, out] = process.argv.slice(2);
  if (!keyPath) throw new Error('usage: fabric-secret <guard ip> <guard node hex> <access-token.cert> <access-token.key.weave> [out]');
  const creds = loadEndpointCredentials(readFileSync(certPath), readFileSync(keyPath));
  // Like OpenWeave's device manager, use an arbitrary local node id for the access-token session.
  const local = 0x0000000000000100n | BigInt(randomInt(1, 0xff));
  const client = await WeaveClient.connect(host, 11095, local, BigInt('0x' + guardHex));
  try {
    const s = await client.establishCase(creds);
    console.log(`CASE with Guard established (key 0x${s.keyId.toString(16)}); Guard cert subject 0x${s.peerCertificate.subjectId?.toString(16)}`);
    const reply = await client.request(FabricProvisioning.profile, FabricProvisioning.GetFabricConfig, Buffer.alloc(0));
    if (reply.profileId !== FabricProvisioning.profile || reply.messageType !== FabricProvisioning.GetFabricConfigComplete) {
      throw new Error(`unexpected reply profile=0x${reply.profileId.toString(16)} type=${reply.messageType}`);
    }
    const cfg = decode(reply.payload);
    const keys = field(cfg, 2);
    const entry = keys && keys.type === 'array' ? keys.value.find((k) => asBigInt(field(k, 1)) === FABRIC_SECRET_KEY_ID) : undefined;
    const data = entry && field(entry, 3);
    const integ = entry && field(entry, 4);
    if (data?.type !== 'bytes' || integ?.type !== 'bytes' || data.value.length !== 16 || integ.value.length !== 20) {
      throw new Error('FabricConfig has no well-formed fabric secret (key 0x1001)');
    }
    const secret = Buffer.concat([data.value, integ.value]).toString('hex');
    if (out) {
      writeFileSync(out, secret + '\n');
      chmodSync(out, 0o600);
      console.log(`Fabric secret (36 bytes) written to ${out}`);
    } else {
      console.log('Fabric secret read (36 bytes); pass an output file to save it.');
    }
  } finally {
    client.close();
  }
}

main().catch((e) => {
  console.error(`FAILED: ${(e as Error).message}`);
  process.exit(1);
});
