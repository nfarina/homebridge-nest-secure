/**
 * Pair a Nest Detect with the Guard's fabric and this plugin's service. Run on the Homebridge host
 * (it needs the identity's access-token private key):
 *
 *   node dist/tools/pair-detect.js --guard-ip <ip> --guard <node hex> --identity <dir> --host <service host> [--port 11095]
 *
 * The Detect's Entry Key comes from $NEST_DETECT_KEY or a prompt. Wake the Detect (press its button
 * until it pulses blue) when asked. Steps, as OpenWeave's device manager does them:
 *   1. CASE to the Guard with the service access token; read its fabric config and Thread network.
 *   2. Enable Thread rendezvous on the Guard and ask it (Remote Passive Rendezvous) to splice the next
 *      joining device onto our connection.
 *   3. Identify the Detect and authenticate with its Entry Key (PASE).
 *   4. Fail-safe; join the Guard's fabric; add and enable the Guard's Thread network; register with
 *      our service (the Detect then reaches us through the Guard's tunnel); disarm the fail-safe.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes, randomInt } from 'node:crypto';
import { createInterface } from 'node:readline';
import { DeviceControlMsg, IDENTIFY_ANY, WeaveClient, WeaveStatusError } from '../weave/client';
import { Profile } from '../weave/constants';
import { loadEndpointCredentials } from '../weave/cert';
import { asBigInt, asNumber, decode, decodeAll, encode, field, type TlvElement } from '../weave/tlv';
import { encodeRegisterServicePairAccount, encodeServiceConfig, NEST_SERVICE_ID, PROFILE_SERVICE_PROVISIONING, ProvisioningMsg } from '../enroll/provisioning';

const NetProv = { AddNetwork: 3, AddNetworkComplete: 4, EnableNetwork: 7, SetRendezvousMode: 10, GetNetworks: 11, GetNetworksComplete: 12 };
const NetTag = { NetworkInformation: 32, NetworkId: 33, NetworkType: 34, ThreadNetworkName: 81, ThreadChannel: 84, ThreadPANId: 85 };
const RENDEZVOUS_THREAD = 0x0002;
const FabricProv = { GetFabricConfig: 3, GetFabricConfigComplete: 4, JoinExistingFabric: 5 };
const np = (tag: number) => ({ profile: Profile.NetworkProvisioning, tag });

function arg(name: string, fallback?: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : fallback;
}

async function promptHidden(question: string): Promise<string> {
  const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: process.stdin.isTTY });
  const out = rl as unknown as { _writeToOutput: (s: string) => void; output: NodeJS.WriteStream };
  out._writeToOutput = (s: string) => out.output.write(s.includes(question) ? s : '');
  const answer = await new Promise<string>((resolve) => rl.question(question, resolve));
  rl.close();
  process.stdout.write('\n');
  return answer.trim();
}

const localId = () => 0x0000000000000100n | BigInt(randomInt(1, 0xff));
const hex16 = (v: bigint) => v.toString(16).padStart(16, '0');

async function guardSession(ip: string, guard: bigint, identity: string): Promise<WeaveClient> {
  const creds = loadEndpointCredentials(readFileSync(join(identity, 'access-token.cert')), readFileSync(join(identity, 'access-token.key.weave')));
  const c = await WeaveClient.connect(ip, 11095, localId(), guard);
  await c.establishCase(creds);
  return c;
}

async function setRendezvous(c: WeaveClient, mode: number): Promise<void> {
  const p = Buffer.alloc(2);
  p.writeUInt16LE(mode);
  await c.request(Profile.NetworkProvisioning, NetProv.SetRendezvousMode, p);
}

function describe(descriptor: Uint8Array): string {
  try {
    const d = decode(descriptor);
    const s = (t: number) => {
      const e = field(d, t);
      return e?.type === 'utf8' ? e.value : undefined;
    };
    const fabric = asBigInt(field(d, 11));
    return `product ${asNumber(field(d, 1)) ?? '?'}, serial ${s(4) ?? '?'}, software ${s(9) ?? '?'}, fabric ${fabric ? hex16(fabric) : 'none'}`;
  } catch {
    return `(${descriptor.length}-byte descriptor)`;
  }
}

async function main(): Promise<void> {
  const guardIp = arg('guard-ip');
  const guardHex = arg('guard');
  const identity = arg('identity');
  const host = arg('host');
  const port = Number(arg('port', '11095'));
  const waitSec = Number(arg('wait', '120'));
  if (!guardIp || !guardHex || !identity || !host) {
    throw new Error('usage: pair-detect --guard-ip <ip> --guard <node hex> --identity <dir> --host <service host> [--port 11095] [--wait 120]');
  }
  const guard = BigInt('0x' + guardHex);
  const detectKey = (process.env.NEST_DETECT_KEY ?? (await promptHidden('Detect Entry Key (6 characters, on the back): '))).toUpperCase();

  // 1. Guard: fabric config and Thread network (with credentials).
  const c = await guardSession(guardIp, guard, identity);
  let rendezvousOn = false;
  try {
    const fc = await c.request(Profile.FabricProvisioning, FabricProv.GetFabricConfig, Buffer.alloc(0));
    if (fc.profileId !== Profile.FabricProvisioning || fc.messageType !== FabricProv.GetFabricConfigComplete) throw new Error('unexpected GetFabricConfig reply');
    const fabricConfig = Buffer.from(fc.payload);
    const guardFabric = asBigInt(field(decode(fabricConfig), 1));
    console.log(`Guard fabric ${guardFabric !== undefined ? hex16(guardFabric) : '?'}`);

    const nets = await c.request(Profile.NetworkProvisioning, NetProv.GetNetworks, Buffer.from([1]));
    if (nets.messageType !== NetProv.GetNetworksComplete) throw new Error(`unexpected GetNetworks reply type ${nets.messageType}`);
    const list = decodeAll(nets.payload.subarray(1), { implicitProfile: Profile.NetworkProvisioning })[0];
    const thread = list?.type === 'array' ? list.value.find((n) => asNumber(field(n, np(NetTag.NetworkType))) === 2) : undefined;
    if (!thread || thread.type !== 'struct') throw new Error("the Guard reported no Thread network");
    const name = field(thread, np(NetTag.ThreadNetworkName));
    console.log(
      `Guard Thread network "${name?.type === 'utf8' ? name.value : '?'}" channel ${asNumber(field(thread, np(NetTag.ThreadChannel))) ?? '?'}` +
        ` PAN 0x${(asNumber(field(thread, np(NetTag.ThreadPANId))) ?? 0).toString(16)}`,
    );
    const addNetwork = Buffer.from(
      encode({
        tag: np(NetTag.NetworkInformation),
        type: 'struct',
        value: thread.value.filter((e: TlvElement) => !(typeof e.tag === 'object' && e.tag?.tag === NetTag.NetworkId)),
      }),
    );

    // 2. Rendezvous through the Guard.
    await setRendezvous(c, RENDEZVOUS_THREAD);
    rendezvousOn = true;
    await c.remotePassiveRendezvous(waitSec, 60, () =>
      console.log(`Waiting up to ${waitSec} s for the Detect: press its button until the light pulses blue…`),
    );
    console.log('A device joined through the Guard.');

    // 3. The Detect.
    const id = await c.identifyJoinedDevice();
    console.log(`Detect ${hex16(id.nodeId)}: ${describe(id.descriptor)}`);
    await c.establishPase(detectKey, 4); // Detects only speak PASE Config4 (EC-JPAKE)
    console.log('Authenticated with the Detect (PASE).');

    // 4. Provision it.
    const token = Buffer.alloc(5);
    token[0] = 1; // arm mode: new fail-safe
    token.writeUInt32LE(randomInt(1, 0xffffffff), 1);
    try {
      await c.request(Profile.DeviceControl, DeviceControlMsg.ArmFailSafe, token);
    } catch (e) {
      console.log(`(fail-safe not armed: ${(e as Error).message})`);
    }

    const detectFabric = asBigInt(field(decode(id.descriptor), 11));
    if (detectFabric !== guardFabric) {
      await c.request(Profile.FabricProvisioning, FabricProv.JoinExistingFabric, fabricConfig);
      console.log("Joined the Guard's fabric.");
    } else console.log("Already on the Guard's fabric.");

    const added = await c.request(Profile.NetworkProvisioning, NetProv.AddNetwork, addNetwork);
    if (added.messageType !== NetProv.AddNetworkComplete || added.payload.length < 4) throw new Error('unexpected AddNetwork reply');
    const netId = Buffer.from(added.payload).readUInt32LE(0);
    await c.request(Profile.NetworkProvisioning, NetProv.EnableNetwork, Buffer.from(added.payload.subarray(0, 4)));
    console.log(`Added and enabled the Guard's Thread network (network id ${netId}).`);

    const identityTrust = [decode(readFileSync(join(identity, 'ca.weave'))), decode(readFileSync(join(identity, 'access-token.cert')))];
    console.log(`Registering with the service at ${host}:${port} (the Detect contacts it through the Guard; up to a minute)…`);
    await c.request(
      PROFILE_SERVICE_PROVISIONING,
      ProvisioningMsg.RegisterServicePairAccount,
      encodeRegisterServicePairAccount(NEST_SERVICE_ID, arg('account', 'homebridge')!, encodeServiceConfig(identityTrust, host, port), randomBytes(32)),
      90000,
    );
    console.log('Registered.');
    try {
      await c.request(Profile.DeviceControl, DeviceControlMsg.DisarmFailSafe, Buffer.alloc(0));
    } catch (e) {
      console.log(`(fail-safe not disarmed: ${(e as Error).message})`);
    }
    console.log(`Done: Detect ${hex16(id.nodeId)} is paired. Add it to the plugin config's "detects".`);
  } finally {
    c.close();
    if (rendezvousOn) {
      try {
        const g = await guardSession(guardIp, guard, identity);
        await setRendezvous(g, 0);
        g.close();
      } catch (e) {
        console.log(`(could not turn off rendezvous mode on the Guard: ${(e as Error).message})`);
      }
    }
  }
}

main().catch((e) => {
  console.error(`FAILED: ${e instanceof WeaveStatusError ? e.message : (e as Error).message}`);
  process.exit(1);
});
