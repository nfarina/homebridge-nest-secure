/**
 * Weave node: sessions, exchanges and reliable messaging over any transport.
 *
 * Transports are TCP connections and UDP "flows" inside the Weave tunnel. Sessions are keyed by
 * (peer node id, key id) as in OpenWeave's fabric state, so a session established with one service
 * endpoint (e.g. Router) is used for messages to others (e.g. WDM).
 *
 * WRM (Weave Reliable Messaging, UDP only): a received message with NeedsAck is acknowledged by
 * piggybacking AckId on our reply on the same exchange, or by a stand-alone Common:Null message.
 * Our UDP messages request acks and are retransmitted until acknowledged.
 */
import { EventEmitter } from 'node:events';
import { randomInt } from 'node:crypto';
import { CaseError, CaseResponder, type CaseSession } from './case';
import type { EndpointCredentials, WeaveCertificate } from './cert';
import { CommonMsg, Profile, SecurityMsg } from './constants';
import {
  decodeHeader,
  encodeMessage,
  encodeStatusReport,
  EncryptionType,
  ExchangeFlag,
  HeaderFlag,
  openMessage,
  openPayload,
  type DecodedHeader,
  type WeaveMessage,
} from './message';

export interface Logger {
  info(msg: string): void;
  warn(msg: string): void;
  debug(msg: string): void;
}

export interface Transport {
  readonly kind: 'tcp' | 'udp';
  readonly description: string;
  /** Send an encoded Weave message (TCP adds framing; UDP wraps it in the tunnel). */
  send(wire: Buffer): void;
  /** TCP: the peer node id last seen on this connection (used when headers omit it). */
  peerNodeId?: bigint;
  /** TCP: the peer's IP address. */
  readonly remoteAddress?: string;
  /** Arrived through a CASE-authenticated Weave tunnel: the sender is on that node's fabric. */
  readonly viaTunnel?: boolean;
}

export const hex = (v: bigint) => '0x' + v.toString(16).padStart(16, '0');

const COMMON_NULL = 2;
const KEY_NOT_FOUND = 12; // Security status code
const WRM_RETRANS_MS = 2000;
const WRM_MAX_RETRANS = 3;

/** One received message, with helpers to answer on its exchange. */
export class Inbound {
  /** Set once an ack for this message has been sent (piggybacked or stand-alone). */
  acked = false;

  constructor(
    readonly node: WeaveNode,
    readonly msg: WeaveMessage,
    readonly transport: Transport,
    readonly peerNodeId: bigint,
    readonly localNodeId: bigint,
    readonly session: CaseSession | undefined,
  ) {}

  get needsAck(): boolean {
    return this.transport.kind === 'udp' && (this.msg.exchangeFlags & ExchangeFlag.NeedsAck) !== 0;
  }

  /** Reply on this exchange. Encrypted with the request's session unless `plaintext` is set. */
  reply(profileId: number, messageType: number, payload: Uint8Array, opts: { plaintext?: boolean } = {}): void {
    const session = opts.plaintext ? undefined : this.session;
    this.node.sendOnExchange({
      transport: this.transport,
      peerNodeId: this.peerNodeId,
      localNodeId: this.localNodeId,
      session,
      version: this.msg.version,
      exchangeId: this.msg.exchangeId,
      initiator: (this.msg.exchangeFlags & ExchangeFlag.Initiator) === 0,
      profileId,
      messageType,
      payload,
      ackMessageId: this.needsAck && !this.acked ? this.msg.messageId : undefined,
    });
    if (this.needsAck) this.acked = true;
  }

  status(profileId: number, statusCode: number, opts: { plaintext?: boolean } = {}): void {
    this.reply(Profile.Common, CommonMsg.StatusReport, encodeStatusReport(profileId, statusCode), opts);
  }
}

export type ProfileHandler = (inb: Inbound) => void;

export interface SendSpec {
  transport: Transport;
  peerNodeId: bigint;
  localNodeId: bigint;
  session?: CaseSession;
  version: 1 | 2;
  exchangeId: number;
  initiator: boolean;
  profileId: number;
  messageType: number;
  payload: Uint8Array;
  ackMessageId?: number;
  /** Override: request an ack (default: UDP, except stand-alone acks). */
  needsAck?: boolean;
}

interface Retrans {
  wire: Buffer;
  transport: Transport;
  tries: number;
  timer: NodeJS.Timeout;
  onAcked?: () => void;
}

export interface WeaveNodeEvents {
  session: [session: CaseSession, transport: Transport];
}

export interface WeaveNodeOptions {
  credentialsFor(endpointId: bigint): EndpointCredentials | undefined;
  /** Node ids allowed to establish CASE sessions. Empty: allow any (logged). */
  allowedPeers?: Set<bigint>;
  /**
   * Also accept CASE from nodes reaching us through a tunnel (Detects behind the Guard: only devices
   * joined to the Guard's fabric are routed there). Called with the new node id.
   */
  acceptTunneledPeer?: (peer: bigint) => boolean;
  log: Logger;
}

export class WeaveNode extends EventEmitter<WeaveNodeEvents> {
  private readonly sessions = new Map<string, CaseSession>();
  private readonly pendingCase = new Map<string, CaseResponder>();
  private readonly handlers = new Map<number, ProfileHandler>();
  /** Continuations for exchanges we're in the middle of, keyed by peer + exchange id. */
  private readonly exchanges = new Map<string, ProfileHandler>();
  private readonly retrans = new Map<string, Retrans>();
  private readonly recentIds = new Map<string, number[]>();
  private nextMessageId = randomInt(1, 0x7fffffff);
  private nextExchangeId = randomInt(1, 0xffff);

  constructor(readonly opts: WeaveNodeOptions) {
    super();
    this.handlers.set(Profile.Security, (inb) => this.onSecurity(inb));
  }

  get log(): Logger {
    return this.opts.log;
  }

  handle(profileId: number, handler: ProfileHandler): void {
    this.handlers.set(profileId, handler);
  }

  /** Message ids come from one counter so every session sees them increase. */
  allocMessageId(): number {
    this.nextMessageId = (this.nextMessageId + 1) >>> 0;
    return this.nextMessageId;
  }

  /** Route further messages on this exchange to `handler` (instead of the profile handler). */
  onExchange(peerNodeId: bigint, exchangeId: number, weInitiated: boolean, handler: ProfileHandler): void {
    this.exchanges.set(`${peerNodeId}:${exchangeId}:${weInitiated}`, handler);
  }

  endExchange(peerNodeId: bigint, exchangeId: number, weInitiated: boolean): void {
    this.exchanges.delete(`${peerNodeId}:${exchangeId}:${weInitiated}`);
  }

  /** Start a new exchange as initiator; returns its id. Replies go to `handler` if given. */
  startExchange(s: Omit<SendSpec, 'exchangeId' | 'initiator' | 'ackMessageId'>, handler?: ProfileHandler): number {
    const exchangeId = this.newExchangeId();
    if (handler) this.onExchange(s.peerNodeId, exchangeId, true, handler);
    this.sendOnExchange({ ...s, exchangeId, initiator: true });
    return exchangeId;
  }

  newExchangeId(): number {
    this.nextExchangeId = (this.nextExchangeId + 1) & 0xffff;
    return this.nextExchangeId;
  }

  session(peerNodeId: bigint, keyId: number): CaseSession | undefined {
    return this.sessions.get(`${peerNodeId}:${keyId}`);
  }

  dropSessionsFor(transport: Transport): void {
    for (const [k, s] of this.sessions) if ((s as CaseSession & { transport?: Transport }).transport === transport) this.sessions.delete(k);
  }

  // -------------------------------------------------------------------------
  // Receive
  // -------------------------------------------------------------------------

  /**
   * Process one encoded message. `defaultLocal` is the local node to assume when the header has no
   * destination. Returns the decrypted tunneled payload for tunneled-data messages (TCP only).
   */
  receive(raw: Buffer, transport: Transport, defaultLocal: bigint): { tunneled: Buffer; session: CaseSession } | undefined {
    let h: DecodedHeader;
    try {
      h = decodeHeader(raw);
    } catch (e) {
      this.log.warn(`${transport.description}: undecodable message: ${(e as Error).message}`);
      return undefined;
    }
    if (h.sourceNodeId !== undefined) transport.peerNodeId = h.sourceNodeId;
    const peer = h.sourceNodeId ?? transport.peerNodeId ?? 0n;
    const local = h.destNodeId ?? defaultLocal;
    const session = h.encryptionType === EncryptionType.None ? undefined : this.session(peer, h.keyId);
    if (h.encryptionType !== EncryptionType.None && !session) {
      // Tell the peer its session is gone (OpenWeave SendKeyErrorMsg) so it re-establishes CASE.
      this.log.info(`${transport.description}: ${hex(peer)} used unknown key 0x${h.keyId.toString(16)}; sending KeyError`);
      const ke = Buffer.alloc(9);
      ke.writeUInt16LE(h.keyId, 0);
      ke[2] = h.encryptionType;
      ke.writeUInt32LE(h.messageId >>> 0, 3);
      ke.writeUInt16LE(KEY_NOT_FOUND, 7);
      this.sendOnExchange({
        transport,
        peerNodeId: peer,
        localNodeId: local,
        version: h.version,
        exchangeId: this.newExchangeId(),
        initiator: true,
        profileId: Profile.Security,
        messageType: SecurityMsg.KeyError,
        payload: ke,
      });
      return undefined;
    }
    const ctx = { peerNodeId: peer, localNodeId: local };

    if (h.extraFlags & HeaderFlag.TunneledData) {
      try {
        return { tunneled: openPayload(h, ctx, session?.keys), session: session! };
      } catch (e) {
        this.log.warn(`${transport.description}: bad tunneled message: ${(e as Error).message}`);
        return undefined;
      }
    }

    let msg: WeaveMessage;
    try {
      msg = openMessage(h, ctx, session?.keys);
    } catch (e) {
      this.log.warn(`${transport.description}: undecodable message from ${hex(peer)}: ${(e as Error).message}`);
      return undefined;
    }
    this.log.debug(
      `${transport.description}: rx ${hex(peer)}→${hex(local)} p=0x${msg.profileId.toString(16)} t=${msg.messageType} ex=0x${msg.exchangeId.toString(16)} ` +
        `id=${msg.messageId} fl=${msg.exchangeFlags}${session ? ` key=0x${session.keyId.toString(16)}` : ''} v${msg.version}`,
    );

    const inb = new Inbound(this, msg, transport, peer, local, session);
    if (transport.kind === 'udp') {
      if (msg.exchangeFlags & ExchangeFlag.AckId && msg.ackMessageId !== undefined) this.acknowledge(peer, msg.ackMessageId);
      if (this.isDuplicate(peer, msg.messageId)) {
        if (inb.needsAck) this.sendStandaloneAck(inb);
        return undefined;
      }
      if (msg.profileId === Profile.Common && msg.messageType === COMMON_NULL) return undefined;
    }

    const weInitiated = (msg.exchangeFlags & ExchangeFlag.Initiator) === 0;
    const handler = this.exchanges.get(`${peer}:${msg.exchangeId}:${weInitiated}`) ?? this.handlers.get(msg.profileId);
    try {
      if (handler) handler(inb);
      else this.log.info(`${transport.description}: unhandled profile 0x${msg.profileId.toString(16)} type ${msg.messageType} from ${hex(peer)}`);
    } catch (e) {
      this.log.warn(`${transport.description}: handler for profile 0x${msg.profileId.toString(16)} failed: ${(e as Error).stack ?? e}`);
    }
    if (inb.needsAck && !inb.acked) this.sendStandaloneAck(inb);
    return undefined;
  }

  private isDuplicate(peer: bigint, messageId: number): boolean {
    const k = String(peer);
    const ids = this.recentIds.get(k) ?? [];
    if (ids.includes(messageId)) return true;
    ids.push(messageId);
    if (ids.length > 64) ids.shift();
    this.recentIds.set(k, ids);
    return false;
  }

  // -------------------------------------------------------------------------
  // Send
  // -------------------------------------------------------------------------

  sendOnExchange(s: SendSpec): number {
    const messageId = this.allocMessageId();
    const needsAck = s.needsAck ?? s.transport.kind === 'udp';
    let flags = s.initiator ? ExchangeFlag.Initiator : 0;
    if (needsAck) flags |= ExchangeFlag.NeedsAck;
    if (s.ackMessageId !== undefined) flags |= ExchangeFlag.AckId;
    const msg: WeaveMessage = {
      version: s.version,
      messageId,
      sourceNodeId: s.localNodeId,
      destNodeId: s.peerNodeId,
      encryptionType: s.session ? EncryptionType.AES128CTRSHA1 : EncryptionType.None,
      keyId: s.session?.keyId ?? 0,
      exchangeFlags: flags,
      messageType: s.messageType,
      exchangeId: s.exchangeId,
      profileId: s.profileId,
      ackMessageId: s.ackMessageId,
      payload: s.payload,
    };
    const wire = encodeMessage(msg, { localNodeId: s.localNodeId, peerNodeId: s.peerNodeId }, s.session?.keys);
    s.transport.send(wire);
    if (needsAck) this.trackRetrans(s.peerNodeId, messageId, wire, s.transport);
    return messageId;
  }

  private sendStandaloneAck(inb: Inbound): void {
    this.sendOnExchange({
      transport: inb.transport,
      peerNodeId: inb.peerNodeId,
      localNodeId: inb.localNodeId,
      session: inb.session,
      version: inb.msg.version,
      exchangeId: inb.msg.exchangeId,
      initiator: (inb.msg.exchangeFlags & ExchangeFlag.Initiator) === 0,
      profileId: Profile.Common,
      messageType: COMMON_NULL,
      payload: Buffer.alloc(0),
      ackMessageId: inb.msg.messageId,
      needsAck: false,
    });
    inb.acked = true;
  }

  private trackRetrans(peer: bigint, messageId: number, wire: Buffer, transport: Transport): void {
    const key = `${peer}:${messageId}`;
    const entry = { wire, transport, tries: 0 } as Retrans;
    const arm = () => {
      entry.timer = setTimeout(() => {
        if (entry.tries++ >= WRM_MAX_RETRANS) {
          this.retrans.delete(key);
          this.log.warn(`${transport.description}: message ${messageId} to ${hex(peer)} never acknowledged`);
          return;
        }
        this.log.debug(`${transport.description}: retransmitting message ${messageId}`);
        transport.send(wire);
        arm();
      }, WRM_RETRANS_MS);
      entry.timer.unref?.();
    };
    arm();
    this.retrans.set(key, entry);
  }

  private acknowledge(peer: bigint, messageId: number): void {
    const key = `${peer}:${messageId}`;
    const e = this.retrans.get(key);
    if (!e) return;
    clearTimeout(e.timer);
    this.retrans.delete(key);
    e.onAcked?.();
  }

  // -------------------------------------------------------------------------
  // CASE responder
  // -------------------------------------------------------------------------

  private onSecurity(inb: Inbound): void {
    const { msg, peerNodeId, localNodeId, transport } = inb;
    const key = `${peerNodeId}:${msg.exchangeId}`;
    try {
      if (msg.messageType === SecurityMsg.CASEBeginSessionRequest) {
        const credentials = this.opts.credentialsFor(localNodeId);
        if (!credentials) throw new CaseError(`no credentials for endpoint ${hex(localNodeId)}`);
        const allowed = this.opts.allowedPeers;
        const responder = new CaseResponder({
          credentials,
          localNodeId,
          peerNodeId,
          verifyPeer: (cert: WeaveCertificate, peer: bigint) => {
            if (cert.subjectId !== peer) throw new CaseError(`certificate subject ${cert.subjectId?.toString(16)} ≠ sender ${hex(peer)}`);
            const tunneledOk = transport.viaTunnel === true && (this.opts.acceptTunneledPeer?.(peer) ?? false);
            if (allowed && allowed.size > 0 && !allowed.has(peer) && !tunneledOk) throw new CaseError(`node ${hex(peer)} not in allowed peers`);
            if (!allowed || allowed.size === 0) this.log.warn(`accepting CASE from ${hex(peer)} (no allowedPeers configured)`);
          },
        });
        const resp = responder.processBeginSessionRequest(msg.payload);
        this.pendingCase.set(key, responder);
        inb.reply(Profile.Security, SecurityMsg.CASEBeginSessionResponse, resp, { plaintext: true });
      } else if (msg.messageType === SecurityMsg.CASEInitiatorKeyConfirm) {
        const responder = this.pendingCase.get(key);
        if (!responder) throw new CaseError('key confirm on unknown exchange');
        this.pendingCase.delete(key);
        const session = responder.processInitiatorKeyConfirm(msg.payload);
        // Bind TCP sessions to their connection so they die with it.
        const stored = Object.assign(session, transport.kind === 'tcp' ? { transport } : {});
        this.sessions.set(`${session.peerNodeId}:${session.keyId}`, stored);
        this.log.info(`CASE session with ${hex(session.peerNodeId)} as ${hex(session.localNodeId)} (key 0x${session.keyId.toString(16)}, ${transport.description})`);
        this.emit('session', session, transport);
      } else {
        this.log.info(`${transport.description}: unhandled security message type ${msg.messageType}`);
      }
    } catch (e) {
      const code = e instanceof CaseError ? e.statusCode : 0;
      this.log.warn(`${transport.description}: CASE with ${hex(peerNodeId)} failed: ${(e as Error).message}`);
      this.pendingCase.delete(key);
      inb.status(Profile.Security, code, { plaintext: true });
    }
  }
}
