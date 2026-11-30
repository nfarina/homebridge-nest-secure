/**
 * Weave service endpoint server (TCP). M1 scope: CASE responder + Service Directory.
 *
 * A CASE session is bound to the TCP connection it was established on, as in OpenWeave.
 * The local node for a message is its destination node id (each service endpoint has its own
 * certificate). Replies mirror the request's message version and always carry both node ids.
 */
import { EventEmitter } from 'node:events';
import { createServer, type Server, type Socket } from 'node:net';
import { randomInt } from 'node:crypto';
import { CaseError, CaseResponder, type CaseSession } from './case';
import type { EndpointCredentials, WeaveCertificate } from './cert';
import { CommonMsg, Profile, SecurityMsg, ServiceDirectoryMsg, ServiceEndpoint } from './constants';
import { encodeServiceEndpointResponse, type DirectoryEntry } from './directory';
import {
  decodeHeader,
  encodeMessage,
  encodeStatusReport,
  EncryptionType,
  ExchangeFlag,
  frameTcp,
  openMessage,
  TcpDeframer,
  type WeaveMessage,
} from './message';

export interface Logger {
  info(msg: string): void;
  warn(msg: string): void;
  debug(msg: string): void;
}

export interface WeaveServerOptions {
  /** Certificate + key for a local service endpoint id, or undefined if we don't serve it. */
  credentialsFor(endpointId: bigint): EndpointCredentials | undefined;
  /** Entries returned to ServiceEndpointQuery. */
  directoryEntries(): DirectoryEntry[];
  /** Node ids allowed to establish CASE sessions. Empty: allow any (logged). */
  allowedPeers?: Set<bigint>;
  log: Logger;
}

export interface WeaveServerEvents {
  session: [session: CaseSession, remote: string];
  directoryQuery: [peerNodeId: bigint, entries: DirectoryEntry[]];
}

const hex = (v: bigint) => '0x' + v.toString(16).padStart(16, '0');

class Connection {
  private readonly deframer = new TcpDeframer();
  private readonly sessions = new Map<number, CaseSession>();
  private readonly pendingCase = new Map<number, CaseResponder>(); // by exchange id
  private nextMessageId = randomInt(1, 0x7fffffff);
  peerNodeId = 0n;

  constructor(
    private readonly socket: Socket,
    private readonly server: WeaveServer,
    private readonly opts: WeaveServerOptions,
    readonly remote: string,
  ) {
    socket.on('data', (d: Buffer) => {
      for (const m of this.deframer.push(d)) this.onMessage(m);
    });
  }

  private onMessage(raw: Buffer): void {
    const log = this.opts.log;
    let msg: WeaveMessage;
    let localNodeId: bigint;
    try {
      const h = decodeHeader(raw);
      if (h.sourceNodeId !== undefined) this.peerNodeId = h.sourceNodeId;
      const session = h.encryptionType === EncryptionType.None ? undefined : this.sessions.get(h.keyId);
      localNodeId = h.destNodeId ?? session?.localNodeId ?? ServiceEndpoint.Directory;
      if (h.encryptionType !== EncryptionType.None && !session) {
        log.warn(`${this.remote}: message with unknown key id 0x${h.keyId.toString(16)} dropped`);
        return;
      }
      msg = openMessage(h, { peerNodeId: this.peerNodeId, localNodeId }, session?.keys);
    } catch (e) {
      log.warn(`${this.remote}: undecodable message dropped: ${(e as Error).message}`);
      return;
    }
    log.debug(`${this.remote}: rx ${hex(this.peerNodeId)}→${hex(localNodeId)} profile=0x${msg.profileId.toString(16)} type=${msg.messageType} ex=0x${msg.exchangeId.toString(16)} enc=${msg.encryptionType}`);

    if (msg.profileId === Profile.Security) this.onSecurity(msg, localNodeId);
    else if (msg.profileId === Profile.ServiceDirectory && msg.messageType === ServiceDirectoryMsg.ServiceEndpointQuery) this.onDirectoryQuery(msg, localNodeId);
    else if (msg.profileId === Profile.Common && msg.messageType === CommonMsg.StatusReport) log.debug(`${this.remote}: status report on exchange 0x${msg.exchangeId.toString(16)}`);
    else log.info(`${this.remote}: unhandled profile=0x${msg.profileId.toString(16)} type=${msg.messageType}`);
  }

  private reply(req: WeaveMessage, localNodeId: bigint, profileId: number, messageType: number, payload: Uint8Array, session?: CaseSession): void {
    const msg: WeaveMessage = {
      version: req.version,
      messageId: this.nextMessageId++ >>> 0,
      sourceNodeId: localNodeId,
      destNodeId: this.peerNodeId,
      encryptionType: session ? EncryptionType.AES128CTRSHA1 : EncryptionType.None,
      keyId: session?.keyId ?? 0,
      exchangeFlags: req.exchangeFlags & ExchangeFlag.Initiator ? 0 : ExchangeFlag.Initiator,
      messageType,
      exchangeId: req.exchangeId,
      profileId,
      payload,
    };
    const wire = encodeMessage(msg, { localNodeId, peerNodeId: this.peerNodeId }, session?.keys);
    this.socket.write(frameTcp(wire));
  }

  private onSecurity(msg: WeaveMessage, localNodeId: bigint): void {
    const log = this.opts.log;
    try {
      if (msg.messageType === SecurityMsg.CASEBeginSessionRequest) {
        const credentials = this.opts.credentialsFor(localNodeId);
        if (!credentials) throw new CaseError(`no credentials for endpoint ${hex(localNodeId)}`);
        const allowed = this.opts.allowedPeers;
        const responder = new CaseResponder({
          credentials,
          localNodeId,
          peerNodeId: this.peerNodeId,
          verifyPeer: (cert: WeaveCertificate, peer: bigint) => {
            if (cert.subjectId !== peer) throw new CaseError(`certificate subject ${cert.subjectId?.toString(16)} ≠ sender ${hex(peer)}`);
            if (allowed && allowed.size > 0 && !allowed.has(peer)) throw new CaseError(`node ${hex(peer)} not in allowed peers`);
            if (!allowed || allowed.size === 0) log.warn(`accepting CASE from ${hex(peer)} (no allowedPeers configured; certificate chain not validated)`);
          },
        });
        const resp = responder.processBeginSessionRequest(msg.payload);
        this.pendingCase.set(msg.exchangeId, responder);
        this.reply(msg, localNodeId, Profile.Security, SecurityMsg.CASEBeginSessionResponse, resp);
        log.debug(`${this.remote}: CASE BeginSessionResponse sent for ${hex(this.peerNodeId)} as ${hex(localNodeId)}`);
      } else if (msg.messageType === SecurityMsg.CASEInitiatorKeyConfirm) {
        const responder = this.pendingCase.get(msg.exchangeId);
        if (!responder) throw new CaseError('key confirm on unknown exchange');
        this.pendingCase.delete(msg.exchangeId);
        const session = responder.processInitiatorKeyConfirm(msg.payload);
        this.sessions.set(session.keyId, session);
        log.info(`CASE session established with ${hex(session.peerNodeId)} as ${hex(session.localNodeId)} (key 0x${session.keyId.toString(16)}, ${this.remote})`);
        this.server.emit('session', session, this.remote);
      } else {
        log.info(`${this.remote}: unhandled security message type ${msg.messageType}`);
      }
    } catch (e) {
      const code = e instanceof CaseError ? e.statusCode : 0;
      log.warn(`${this.remote}: CASE failed: ${(e as Error).message}`);
      this.pendingCase.delete(msg.exchangeId);
      this.reply(msg, localNodeId, Profile.Common, CommonMsg.StatusReport, encodeStatusReport(Profile.Security, code));
    }
  }

  private onDirectoryQuery(msg: WeaveMessage, localNodeId: bigint): void {
    const session = this.sessions.get(msg.keyId);
    if (!session || msg.encryptionType === EncryptionType.None) {
      this.opts.log.warn(`${this.remote}: unauthenticated directory query refused`);
      this.reply(msg, localNodeId, Profile.Common, CommonMsg.StatusReport, encodeStatusReport(Profile.Common, 0x0014));
      return;
    }
    const entries = this.opts.directoryEntries();
    this.reply(msg, localNodeId, Profile.ServiceDirectory, ServiceDirectoryMsg.ServiceEndpointResponse, encodeServiceEndpointResponse(entries), session);
    this.opts.log.info(`directory answered ${hex(session.peerNodeId)}: ${entries.map((e) => `${e.endpointId.toString(16).slice(-2)}→${e.host}:${e.port}`).join(' ')}`);
    this.server.emit('directoryQuery', session.peerNodeId, entries);
  }
}

export class WeaveServer extends EventEmitter<WeaveServerEvents> {
  private readonly servers: Server[] = [];

  constructor(private readonly opts: WeaveServerOptions) {
    super();
  }

  listenTcp(port: number, host?: string): Promise<void> {
    const srv = createServer((socket) => {
      const remote = `${socket.remoteAddress}:${socket.remotePort}`;
      this.opts.log.debug(`TCP connection from ${remote} on :${port}`);
      socket.on('error', (e) => this.opts.log.debug(`${remote}: ${e.message}`));
      socket.on('close', () => this.opts.log.debug(`${remote}: closed`));
      new Connection(socket, this, this.opts, remote);
    });
    this.servers.push(srv);
    return new Promise((resolve, reject) => {
      srv.once('error', reject);
      srv.listen(port, host, () => resolve());
    });
  }

  close(): void {
    for (const s of this.servers) s.close();
  }
}
