/**
 * Read the Guard's fabric secret over a CASE session authenticated with the service access token.
 *
 *   node dist/tools/fabric-secret.js <guard ip> <guard node hex> <access-token.cert> <access-token.key.weave> [out file]
 *
 * The access token's certificate is trusted by the Guard because it is included in the service config
 * written at enrollment. The secret is written to [out file] (chmod 600), never printed.
 */
import { readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { loadEndpointCredentials } from '../weave/cert';
import { fetchFabricSecret } from '../guard/fabric';

async function main(): Promise<void> {
  const [host, guardHex, certPath, keyPath, out] = process.argv.slice(2);
  if (!keyPath) throw new Error('usage: fabric-secret <guard ip> <guard node hex> <access-token.cert> <access-token.key.weave> [out]');
  const secret = await fetchFabricSecret(host, BigInt('0x' + guardHex), loadEndpointCredentials(readFileSync(certPath), readFileSync(keyPath)));
  if (out) {
    writeFileSync(out, secret.toString('hex') + '\n');
    chmodSync(out, 0o600);
    console.log(`Fabric secret (36 bytes) written to ${out}`);
  } else {
    console.log('Fabric secret read (36 bytes); pass an output file to save it.');
  }
}

main().catch((e) => {
  console.error(`FAILED: ${(e as Error).message}`);
  process.exit(1);
});
