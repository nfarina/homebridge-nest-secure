/**
 * Act like a Guard: CASE-authenticate to a Weave service directory over TCP and query it.
 *
 *   node dist/tools/case-probe.js <host> <port> <local node id hex> <cert.weave> <key.weave> [config1|config2]
 *
 * Used to test our CASE + message layer against real OpenWeave (NSR's directory with its self-test CA
 * hook), and our own server against our own client.
 */
import { readFileSync } from 'node:fs';
import { connect } from 'node:net';
import { randomInt } from 'node:crypto';
import { CaseInitiator } from '../weave/case';
import { loadEndpointCredentials } from '../weave/cert';
import { CASEConfig, CommonMsg, Profile, SecurityMsg, ServiceDirectoryMsg, ServiceEndpoint } from '../weave/constants';
import { decodeServiceEndpointResponse } from '../weave/directory';
import {
  decodeHeader,
  decodeStatusReport,
  encodeMessage,
  EncryptionType,
  ExchangeFlag,
  frameTcp,
  openMessage,
  TcpDeframer,
  type WeaveMessage,
} from '../weave/message';

async function main(): Promise<void> {
  const [host, portStr, nodeHex, certPath, keyPath, cfg] = process.argv.slice(2);
  if (!keyPath) throw new Error('usage: case-probe <host> <port> <node id hex> <cert.weave> <key.weave> [config1|config2]');
  const local = BigInt('0x' + nodeHex);
  const peer = ServiceEndpoint.Directory;
  const ctx = { localNodeId: local, peerNodeId: peer };
  const creds = loadEndpointCredentials(readFileSync(certPath), readFileSync(keyPath));
  const config = cfg === 'config1' ? CASEConfig.Config1 : CASEConfig.Config2;
  const init = new CaseInitiator({ credentials: creds, localNodeId: local, peerNodeId: peer, config });

  const sock = connect(Number(portStr), host);
  const deframer = new TcpDeframer();
  const queue: Buffer[] = [];
  let waiter: ((b: Buffer) => void) | undefined;
  sock.on('data', (d: Buffer) => {
    for (const m of deframer.push(d)) {
      if (waiter) {
        const w = waiter;
        waiter = undefined;
        w(m);
      } else queue.push(m);
    }
  });
  const next = (ms = 10000) =>
    new Promise<Buffer>((resolve, reject) => {
      const q = queue.shift();
      if (q) return resolve(q);
      const t = setTimeout(() => reject(new Error('timed out waiting for a message')), ms);
      waiter = (b) => {
        clearTimeout(t);
        resolve(b);
      };
    });
  sock.on('close', () => waiter && console.log('connection closed by peer'));
  await new Promise<void>((resolve, reject) => sock.once('connect', resolve).once('error', reject));

  let messageId = randomInt(1, 0x7fffffff);
  const exchangeId = randomInt(1, 0xffff);
  const send = (m: Partial<WeaveMessage> & Pick<WeaveMessage, 'profileId' | 'messageType' | 'payload'>) => {
    const msg: WeaveMessage = {
      version: 1,
      messageId: messageId++,
      sourceNodeId: local,
      destNodeId: peer,
      encryptionType: EncryptionType.None,
      keyId: 0,
      exchangeFlags: ExchangeFlag.Initiator,
      exchangeId,
      ...m,
    };
    const keys = msg.encryptionType === EncryptionType.None ? undefined : init.session?.keys;
    sock.write(frameTcp(encodeMessage(msg, ctx, keys)));
  };
  const receive = async () => {
    const h = decodeHeader(await next());
    const m = openMessage(h, ctx, h.encryptionType ? init.session?.keys : undefined);
    if (m.profileId === Profile.Common && m.messageType === CommonMsg.StatusReport) {
      const s = decodeStatusReport(m.payload);
      throw new Error(`peer sent StatusReport profile=0x${s.profileId.toString(16)} code=0x${s.statusCode.toString(16)}`);
    }
    return m;
  };

  console.log(`CASE (${config === CASEConfig.Config1 ? 'Config1' : 'Config2'}) → ${host}:${portStr} as ${nodeHex}, key id 0x${init.keyId.toString(16)}`);
  send({ profileId: Profile.Security, messageType: SecurityMsg.CASEBeginSessionRequest, payload: init.beginSessionRequest() });
  const resp = await receive();
  if (resp.profileId !== Profile.Security || resp.messageType !== SecurityMsg.CASEBeginSessionResponse) {
    throw new Error(`unexpected message profile=0x${resp.profileId.toString(16)} type=${resp.messageType}`);
  }
  const confirm = init.processBeginSessionResponse(resp.payload);
  console.log(`BeginSessionResponse verified: responder cert subject 0x${init.session!.peerCertificate.subjectId?.toString(16)}, keys derived, responder key confirmation OK`);
  send({ profileId: Profile.Security, messageType: SecurityMsg.CASEInitiatorKeyConfirm, payload: confirm });

  send({
    exchangeId: (exchangeId + 1) & 0xffff,
    encryptionType: EncryptionType.AES128CTRSHA1,
    keyId: init.keyId,
    profileId: Profile.ServiceDirectory,
    messageType: ServiceDirectoryMsg.ServiceEndpointQuery,
    payload: Buffer.alloc(0),
  });
  const answer = await receive();
  if (answer.profileId !== Profile.ServiceDirectory || answer.messageType !== ServiceDirectoryMsg.ServiceEndpointResponse) {
    throw new Error(`unexpected message profile=0x${answer.profileId.toString(16)} type=${answer.messageType}`);
  }
  const dir = decodeServiceEndpointResponse(answer.payload);
  console.log('Encrypted ServiceEndpointResponse:');
  for (const e of dir.entries) console.log(`  0x${e.endpointId.toString(16)} → ${e.host}:${e.port}`);
  sock.end();
}

main().catch((e) => {
  console.error(`FAILED: ${(e as Error).message}`);
  process.exit(1);
});
