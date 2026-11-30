/**
 * Run the Weave server outside Homebridge, for protocol work.
 *
 *   node dist/tools/dev-server.js --pki <service-identity dir> --advertise <host>
 *        [--port 11096] [--gateway-port 11095] [--pairing-port 11097] [--allow <node hex>,...] [--debug]
 *
 * <service-identity dir> holds <role>.weave / <role>.key.weave for directory, tunnel, router,
 * pairing, wdm and timesync (the layout NSR's create_owner_pki_v2.py writes).
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { loadEndpointCredentials, type EndpointCredentials } from '../weave/cert';
import { ServiceEndpoint } from '../weave/constants';
import { WeaveServer } from '../weave/server';

const ROLES: Record<string, bigint> = {
  directory: ServiceEndpoint.Directory,
  tunnel: ServiceEndpoint.Tunnel,
  router: ServiceEndpoint.Router,
  pairing: ServiceEndpoint.Pairing,
  wdm: ServiceEndpoint.Wdm,
  timesync: ServiceEndpoint.TimeSync,
};

function arg(name: string, fallback?: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : fallback;
}

async function main(): Promise<void> {
  const pki = arg('pki');
  const advertise = arg('advertise');
  if (!pki || !advertise) throw new Error('usage: dev-server --pki <dir> --advertise <host> [--port 11096] ...');
  const port = Number(arg('port', '11096'));
  const gatewayPort = Number(arg('gateway-port', '11095'));
  const pairingPort = Number(arg('pairing-port', '11097'));
  const debug = process.argv.includes('--debug');
  const allowed = new Set((arg('allow') ?? '').split(',').filter(Boolean).map((h) => BigInt('0x' + h)));

  const creds = new Map<bigint, EndpointCredentials>();
  for (const [role, id] of Object.entries(ROLES)) {
    const cert = join(pki, `${role}.weave`);
    const key = join(pki, `${role}.key.weave`);
    if (existsSync(cert) && existsSync(key)) creds.set(id, loadEndpointCredentials(readFileSync(cert), readFileSync(key)));
  }
  if (!creds.has(ServiceEndpoint.Directory)) throw new Error(`no directory.weave/directory.key.weave in ${pki}`);

  const ts = () => new Date().toISOString().slice(11, 23);
  const server = new WeaveServer({
    credentialsFor: (id) => creds.get(id),
    directoryEntries: () => [
      { endpointId: ServiceEndpoint.Tunnel, host: advertise, port: gatewayPort },
      { endpointId: ServiceEndpoint.Router, host: advertise, port: gatewayPort },
      { endpointId: ServiceEndpoint.Pairing, host: advertise, port: pairingPort },
      { endpointId: ServiceEndpoint.Wdm, host: advertise, port: gatewayPort },
      { endpointId: ServiceEndpoint.TimeSync, host: advertise, port: gatewayPort },
    ],
    allowedPeers: allowed,
    log: {
      info: (m) => console.log(`${ts()} ${m}`),
      warn: (m) => console.log(`${ts()} WARN ${m}`),
      debug: (m) => debug && console.log(`${ts()} debug ${m}`),
    },
  });
  await server.listenTcp(port);
  console.log(`${ts()} Weave directory on TCP :${port} (${creds.size} endpoint credentials), advertising ${advertise}`);
}

main().catch((e) => {
  console.error((e as Error).message);
  process.exit(1);
});
