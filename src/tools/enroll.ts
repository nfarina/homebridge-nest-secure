/**
 * Enroll a Nest Guard (already on Wi-Fi) with this plugin's service, over the LAN.
 *
 *   node dist/tools/enroll.js --guard-ip <ip> --guard <node hex> --identity <dir> --host <service host> [--port 11095]
 *                             [--old-identity <dir>] [--account homebridge] [--check]
 *
 * Authenticates with the Guard's Entry Key (PASE; read from $NEST_ENTRY_KEY or prompted), then
 * replaces the Guard's service registration with one pointing at <host>:<port>, trusting our CA.
 * The plugin must already be running at <host>:<port>: during registration the Guard contacts its
 * directory and pairing endpoint. --check only authenticates and reports the Guard's fabric.
 * --old-identity: the identity the Guard is currently registered with (its access token is needed to
 * remove that registration). Only the new identity's certificates are read (ca.weave, access-token.cert).
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes, randomInt } from 'node:crypto';
import { createInterface } from 'node:readline';
import { WeaveClient, WeaveStatusError } from '../weave/client';
import { CommonMsg, Profile } from '../weave/constants';
import { decodeStatusReport } from '../weave/message';
import { decode, asBigInt, field } from '../weave/tlv';
import { loadEndpointCredentials } from '../weave/cert';
import {
  encodeRegisterServicePairAccount,
  encodeServiceConfig,
  encodeUnregisterService,
  encodeUpdateService,
  NEST_SERVICE_ID,
  PROFILE_SERVICE_PROVISIONING,
  ProvisioningMsg,
  ProvisioningStatus,
} from '../enroll/provisioning';

const IDENTIFY_ANY = Buffer.from('ffffffffffffffff00000000ffffffff', 'hex');

function arg(name: string, fallback?: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : fallback;
}

async function promptHidden(question: string): Promise<string> {
  const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
  const out = rl as unknown as { _writeToOutput: (s: string) => void; output: NodeJS.WriteStream };
  out._writeToOutput = (s: string) => out.output.write(s.includes(question) ? s : '');
  const answer = await new Promise<string>((resolve) => rl.question(question, resolve));
  rl.close();
  process.stdout.write('\n');
  return answer.trim();
}

function statusOf(m: { profileId: number; messageType: number; payload: Uint8Array }) {
  return m.profileId === Profile.Common && m.messageType === CommonMsg.StatusReport ? decodeStatusReport(m.payload) : undefined;
}

async function main(): Promise<void> {
  const guardIp = arg('guard-ip');
  const guardHex = arg('guard');
  const identity = arg('identity');
  const host = arg('host');
  const port = Number(arg('port', '11095'));
  const check = process.argv.includes('--check');
  if (!guardIp || !guardHex || (!check && (!identity || !host))) {
    throw new Error('usage: enroll --guard-ip <ip> --guard <node hex> --identity <dir> --host <service host> [--port 11095] [--check]');
  }
  const entryKey = process.env.NEST_ENTRY_KEY ?? (await promptHidden('Guard Entry Key (6 characters, on the bottom label): '));

  const client = await WeaveClient.connect(guardIp, 11095, 0x0000000000000100n | BigInt(randomInt(1, 0xff)), BigInt('0x' + guardHex));
  try {
    await client.establishPase(entryKey);
    console.log('Authenticated with the Guard (PASE).');

    const ident = await client.request(Profile.DeviceDescription, 1, IDENTIFY_ANY);
    const desc = decode(ident.payload);
    const fabricId = asBigInt(field(desc, 11)) ?? 0n;
    console.log(`Guard fabric: ${fabricId ? fabricId.toString(16).padStart(16, '0') : 'none (set it up over Bluetooth first)'}`);
    if (check) return;
    if (!fabricId) throw new Error('The Guard has no fabric; run the Bluetooth setup first.');

    const trusted = [decode(readFileSync(join(identity!, 'ca.weave'))), decode(readFileSync(join(identity!, 'access-token.cert')))];
    const serviceConfig = encodeServiceConfig(trusted, host!, port);

    // Moving a Guard between our services: re-point the existing registration with UpdateService over
    // a CASE session with the old service's access token. Unregister + register races the Guard's
    // teardown and can leave a registration stuck (Busy until a factory reset).
    const oldIdentity = arg('old-identity');
    if (oldIdentity) {
      const oldCreds = loadEndpointCredentials(readFileSync(join(oldIdentity, 'access-token.cert')), readFileSync(join(oldIdentity, 'access-token.key.weave')));
      const svc = await WeaveClient.connect(guardIp, 11095, 0x0000000000000100n | BigInt(randomInt(1, 0xff)), BigInt('0x' + guardHex));
      try {
        await svc.establishCase(oldCreds);
        await svc.request(PROFILE_SERVICE_PROVISIONING, ProvisioningMsg.UpdateService, encodeUpdateService(NEST_SERVICE_ID, serviceConfig), 30000);
        console.log(`Done: the Guard's service registration now points at ${host}:${port} (UpdateService).`);
        return;
      } finally {
        svc.close();
      }
    }

    // Removing an existing registration needs the service's own authority: over PASE the Guard answers
    // AccessDenied, so use a CASE session with the access token of the service it's registered to.
    const unregister = async (c: WeaveClient, how: string) => {
      try {
        await c.request(PROFILE_SERVICE_PROVISIONING, ProvisioningMsg.UnregisterService, encodeUnregisterService(NEST_SERVICE_ID));
        console.log(`Removed the previous service registration (${how}).`);
        await new Promise((r) => setTimeout(r, 60000)); // let the Guard finish tearing down its old service
        return true;
      } catch (e) {
        if (e instanceof WeaveStatusError && e.profileId === PROFILE_SERVICE_PROVISIONING && e.statusCode === ProvisioningStatus.NoSuchService) {
          console.log('No previous service registration.');
          return true;
        }
        if (e instanceof WeaveStatusError && e.profileId === Profile.Common && e.statusCode === 0x14) return false;
        throw e;
      }
    };
    const oldDir = arg('old-identity') ?? identity!;
    const haveToken = existsSync(join(oldDir, 'access-token.key.weave'));
    const handledByPase = await unregister(client, 'Entry Key');
    if (!handledByPase && !haveToken) {
      console.log('No access token key here to check for an existing registration; assuming the Guard has none.');
    } else if (!handledByPase) {
      const tokenCreds = loadEndpointCredentials(readFileSync(join(oldDir, 'access-token.cert')), readFileSync(join(oldDir, 'access-token.key.weave')));
      const svc = await WeaveClient.connect(guardIp, 11095, 0x0000000000000100n | BigInt(randomInt(1, 0xff)), BigInt('0x' + guardHex));
      try {
        await svc.establishCase(tokenCreds);
      } catch (e) {
        // Without a registration (or registered to someone else's service) the Guard doesn't trust our token.
        console.log(`No service registration of ours to remove (${(e as Error).message}).`);
        svc.close();
      }
      if (svc.session) {
        try {
          if (!(await unregister(svc, 'service access token'))) throw new Error('the Guard refused to drop its current service');
        } finally {
          svc.close();
        }
      }
    }

    // Dropping the old service resets the Guard's connections: register on a fresh PASE session.
    // The Guard answers Busy (Common 0x40) for a while after its service changed; retry.
    client.close();
    let reg;
    for (let attempt = 1; ; attempt++) {
      const regClient = await WeaveClient.connect(guardIp, 11095, 0x0000000000000100n | BigInt(randomInt(1, 0xff)), BigInt('0x' + guardHex));
      try {
        await regClient.establishPase(entryKey);
        console.log(`Registering service at ${host}:${port} (the Guard now contacts it; up to a minute)…`);
        reg = await regClient.request(
          PROFILE_SERVICE_PROVISIONING,
          ProvisioningMsg.RegisterServicePairAccount,
          encodeRegisterServicePairAccount(NEST_SERVICE_ID, arg('account', 'homebridge')!, serviceConfig, randomBytes(32)),
          70000,
        );
        break;
      } catch (e) {
        const busy = e instanceof WeaveStatusError && e.profileId === Profile.Common && e.statusCode === 0x40;
        if (!busy || attempt >= 6) throw e;
        console.log('The Guard is busy; retrying in 15 s…');
        await new Promise((r) => setTimeout(r, 15000));
      } finally {
        regClient.close();
      }
    }
    const rs = statusOf(reg);
    if (!rs || rs.statusCode !== 0) {
      throw new Error(rs ? `registration refused: profile 0x${rs.profileId.toString(16)} code ${rs.statusCode}` : 'unexpected reply to registration');
    }
    console.log('Done: the Guard is enrolled with this service.');
  } finally {
    client.close();
  }
}

main().catch((e) => {
  if (e instanceof WeaveStatusError && e.profileId === PROFILE_SERVICE_PROVISIONING) {
    const names: Record<number, string> = { 5: 'pairing server error (is the plugin running and reachable?)', 6: 'invalid pairing token', 8: 'service communication error' };
    console.error(`FAILED: ${names[e.statusCode] ?? e.message}`);
  } else console.error(`FAILED: ${(e as Error).message}`);
  process.exit(1);
});
