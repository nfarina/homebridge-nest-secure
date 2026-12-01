/**
 * Run the Weave server outside Homebridge, for protocol work.
 *
 *   node dist/tools/dev-server.js --pki <service-identity dir> --advertise <host>
 *        [--port 11096] [--gateway] [--gateway-port 11095] [--pairing-port 11097] [--allow <node hex>,...] [--debug]
 *
 * --gateway also serves the gateway (tunnel, CASE with Router/WDM endpoints) on --gateway-port.
 * --guard <node hex> [--settings guard-settings.json] runs the WDM service for that Guard.
 *
 * <service-identity dir> holds <role>.weave / <role>.key.weave for directory, tunnel, router,
 * pairing, wdm and timesync (the layout NSR's create_owner_pki_v2.py writes).
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { loadEndpointCredentials, type EndpointCredentials } from '../weave/cert';
import { ServiceEndpoint } from '../weave/constants';
import { WeaveServer } from '../weave/server';
import { GuardService } from '../guard/service';
import type { GuardSettings } from '../guard/settings';

/** Read settings in NSR's guard-settings.json format (users, timing, app keys, fabric secret). */
function loadNsrSettings(path: string): GuardSettings | undefined {
  if (!existsSync(path)) return undefined;
  const d = JSON.parse(readFileSync(path, 'utf8'));
  const hexKey = (k: string) => Buffer.from(String(d[k] ?? ''), 'hex');
  const keys = {
    fabricSecret: hexKey('fabric_secret_hex'),
    epochKey: hexKey('epoch_key_hex'),
    masterKeyPhysical: hexKey('master_key_physical_hex'),
    masterKeyStructure: hexKey('master_key_structure_hex'),
    masterKeyControl: hexKey('master_key_control_hex'),
  };
  if (keys.fabricSecret.length !== 36 || keys.epochKey.length !== 32) return undefined;
  return {
    users: (d.users ?? []).map((u: Record<string, unknown>) => ({
      key: Number(u.dict_key ?? 1),
      userId: BigInt('0x' + String(u.user_id)),
      pin: String(u.pin ?? ''),
      enabled: u.enabled !== false && u.user_enabled !== false,
    })),
    timezone: String(d.timezone_name ?? 'UTC'),
    utcOffsetMinutes: Number(d.utc_offset_minutes ?? 0),
    exitAllowanceSec: Number(d.exit_allowance_sec ?? 60),
    prealarmAwaySec: Number(d.prealarm_away_sec ?? 30),
    prealarmHomeSec: Number(d.prealarm_home_sec ?? 30),
    armingRequiresAuth: Boolean(d.arming_requires_auth),
    motionDetectionEnabled: d.motion_detection_enabled !== false,
    homeMotionEnabled: Boolean(d.home_motion_enabled),
    awayMotionEnabled: d.away_motion_enabled !== false,
    homeGlassBreakEnabled: Boolean(d.home_glass_break_enabled),
    awayGlassBreakEnabled: d.away_glass_break_enabled !== false,
    microphoneEnabled: d.microphone_enabled !== false,
    bypassFeatureEnabled: d.bypass_feature_enabled !== false,
    appConfigComplete: d.app_configuration_complete !== false,
    deviceReady: d.device_ready !== false,
    detects: [],
    keys,
  };
}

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
  const settingsPath = arg('settings');
  const guardHex = arg('guard');
  if (guardHex) {
    const settings = settingsPath ? loadNsrSettings(settingsPath) : undefined;
    console.log(`${ts()} Guard ${guardHex}: ${settings ? `${settings.users.length} user(s), keys loaded` : 'no settings (no PINs will be pushed)'}`);
    new GuardService(server.node, BigInt('0x' + guardHex), () => settings);
  }

  // Not implemented yet: log what arrives.
  const logOnly = (name: string) => (inb: import('../weave/node').Inbound) =>
    console.log(`${ts()} ${name} rx type=0x${inb.msg.messageType.toString(16)} ex=0x${inb.msg.exchangeId.toString(16)} len=${inb.msg.payload.length}`);
  server.node.handle(0x00000006, logOnly('Time'));
  server.node.handle(0x0000000d, logOnly('BDX'));

  await server.listenTcp(port);
  console.log(`${ts()} Weave directory on TCP :${port} (${creds.size} endpoint credentials), advertising ${advertise}`);
  if (process.argv.includes('--gateway')) {
    await server.listenTcp(gatewayPort);
    console.log(`${ts()} Weave gateway (tunnel) on TCP :${gatewayPort}`);
  }
}

main().catch((e) => {
  console.error((e as Error).message);
  process.exit(1);
});
