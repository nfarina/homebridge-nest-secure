/**
 * Minimal Weave TCP client: connect, CASE as initiator, then request/response on new exchanges.
 * Used for talking to the Guard directly (e.g. GetFabricConfig with the access token) and for probes.
 */
import { connect, type Socket } from 'node:net';
import { randomInt } from 'node:crypto';
import { CaseInitiator, type CaseSession } from './case';
import { PaseInitiator } from './pase';
import { PaseInitiatorEC } from './pase-ec';
import type { EndpointCredentials } from './cert';
import { CASEConfig, CommonMsg, Profile, SecurityMsg } from './constants';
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
} from './message';

const ANY_NODE_ID = 0xffffffffffffffffn;
/** IdentifyRequest matching any device: fabric any, modes 0, vendor any, product any. */
export const IDENTIFY_ANY = Buffer.from('ffffffffffffffff00000000ffffffff', 'hex');
export const DeviceControlMsg = {
  ArmFailSafe: 2,
  DisarmFailSafe: 3,
  DisableConnectionMonitor: 5,
  RemotePassiveRendezvous: 6,
  RemoteConnectionComplete: 7,
} as const;

export class WeaveStatusError extends Error {
  constructor(
    readonly profileId: number,
    readonly statusCode: number,
  ) {
    super(`peer sent StatusReport profile=0x${profileId.toString(16)} code=0x${statusCode.toString(16)}`);
  }
}

export class WeaveClient {
  private readonly deframer = new TcpDeframer();
  private readonly queue: Buffer[] = [];
  private waiter?: (b: Buffer | null) => void;
  private closed = false;
  private messageId = randomInt(1, 0x7fffffff);
  private exchangeId = randomInt(1, 0xffff);
  session?: CaseSession;

  private constructor(
    private readonly socket: Socket,
    readonly localNodeId: bigint,
    /** Changes after a Remote Passive Rendezvous: the connection then leads to the joined device. */
    public peerNodeId: bigint,
  ) {
    socket.on('data', (d: Buffer) => {
      for (const m of this.deframer.push(d)) this.deliver(m);
    });
    socket.on('close', () => {
      this.closed = true;
      this.deliver(null);
    });
    socket.on('error', () => undefined);
  }

  /**
   * Connect, retrying short attempts for up to `timeoutMs`: a Guard in Wi-Fi power-save often
   * misses the first SYNs (NSR's wake_guard does the same).
   */
  static async connect(host: string, port: number, localNodeId: bigint, peerNodeId: bigint, timeoutMs = 30000): Promise<WeaveClient> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      try {
        return await WeaveClient.connectOnce(host, port, localNodeId, peerNodeId, Math.min(3000, Math.max(500, deadline - Date.now())));
      } catch (e) {
        if (Date.now() >= deadline) throw e;
        await new Promise((r) => setTimeout(r, 250));
      }
    }
  }

  private static async connectOnce(host: string, port: number, localNodeId: bigint, peerNodeId: bigint, timeoutMs: number): Promise<WeaveClient> {
    const socket = connect(port, host);
    await new Promise<void>((resolve, reject) => {
      const t = setTimeout(() => {
        socket.destroy();
        reject(new Error(`connect to ${host}:${port} timed out`));
      }, timeoutMs);
      socket.once('connect', () => {
        clearTimeout(t);
        resolve();
      });
      socket.once('error', (e) => {
        clearTimeout(t);
        reject(e);
      });
    });
    return new WeaveClient(socket, localNodeId, peerNodeId);
  }

  private deliver(m: Buffer | null): void {
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = undefined;
      w(m);
    } else if (m) this.queue.push(m);
  }

  private next(timeoutMs: number): Promise<Buffer> {
    const q = this.queue.shift();
    if (q) return Promise.resolve(q);
    if (this.closed) return Promise.reject(new Error('connection closed by peer'));
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => {
        this.waiter = undefined;
        reject(new Error('timed out waiting for a reply'));
      }, timeoutMs);
      this.waiter = (b) => {
        clearTimeout(t);
        if (b) resolve(b);
        else reject(new Error('connection closed by peer'));
      };
    });
  }

  private send(exchangeId: number, profileId: number, messageType: number, payload: Uint8Array, encrypted: boolean): void {
    const msg: WeaveMessage = {
      version: 1,
      messageId: this.messageId++ >>> 0,
      sourceNodeId: this.localNodeId,
      destNodeId: this.peerNodeId,
      encryptionType: encrypted ? EncryptionType.AES128CTRSHA1 : EncryptionType.None,
      keyId: encrypted ? this.session!.keyId : 0,
      exchangeFlags: ExchangeFlag.Initiator,
      messageType,
      exchangeId,
      profileId,
      payload,
    };
    const ctx = { localNodeId: this.localNodeId, peerNodeId: this.peerNodeId };
    this.socket.write(frameTcp(encodeMessage(msg, ctx, encrypted ? this.session!.keys : undefined)));
  }

  private async receive(timeoutMs: number): Promise<WeaveMessage> {
    const h = decodeHeader(await this.next(timeoutMs));
    const ctx = { localNodeId: this.localNodeId, peerNodeId: this.peerNodeId };
    const m = openMessage(h, ctx, h.encryptionType === EncryptionType.None ? undefined : this.session?.keys);
    if (m.profileId === Profile.Common && m.messageType === CommonMsg.StatusReport) {
      const s = decodeStatusReport(m.payload);
      if (s.statusCode !== 0) throw new WeaveStatusError(s.profileId, s.statusCode);
    }
    return m;
  }

  /** Establish a CASE session with the given local credentials. */
  async establishCase(credentials: EndpointCredentials, config: number = CASEConfig.Config2): Promise<CaseSession> {
    const init = new CaseInitiator({ credentials, localNodeId: this.localNodeId, peerNodeId: this.peerNodeId, config });
    const ex = this.exchangeId++ & 0xffff;
    this.send(ex, Profile.Security, SecurityMsg.CASEBeginSessionRequest, init.beginSessionRequest(), false);
    const resp = await this.receive(15000);
    if (resp.profileId !== Profile.Security || resp.messageType !== SecurityMsg.CASEBeginSessionResponse) {
      throw new Error(`unexpected CASE reply profile=0x${resp.profileId.toString(16)} type=${resp.messageType}`);
    }
    const confirm = init.processBeginSessionResponse(resp.payload);
    this.send(ex, Profile.Security, SecurityMsg.CASEInitiatorKeyConfirm, confirm, false);
    this.session = init.session!;
    return this.session;
  }

  /**
   * Establish a PASE session with the device's Entry Key (pairing code). Config1 (MODP J-PAKE) works
   * with the Guard; Detects only accept Config4 (EC-JPAKE secp224r1), and take a while to compute it.
   */
  async establishPase(entryKey: string, config: 1 | 4 = 1): Promise<void> {
    const pase = config === 4 ? new PaseInitiatorEC(entryKey, this.localNodeId, this.peerNodeId) : new PaseInitiator(entryKey, this.localNodeId, this.peerNodeId);
    const ex = this.exchangeId++ & 0xffff;
    const expect = async (type: number) => {
      const m = await this.receive(60000);
      if (m.profileId !== Profile.Security || m.messageType !== type) {
        throw new Error(`unexpected PASE reply profile=0x${m.profileId.toString(16)} type=${m.messageType} (wanted ${type})`);
      }
      return m.payload;
    };
    this.send(ex, Profile.Security, 1, pase.step1(), false);
    const r1 = await expect(2);
    const r2 = await expect(3);
    this.send(ex, Profile.Security, 4, pase.step2(r1, r2), false);
    pase.finish(await expect(5));
    this.session = {
      keyId: pase.keyId,
      peerNodeId: this.peerNodeId,
      localNodeId: this.localNodeId,
      config: 0,
      keys: pase.keys!,
      peerCertificate: undefined as never,
    };
  }

  private async receiveOn(exchangeId: number, timeoutMs: number): Promise<WeaveMessage> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const m = await this.receive(Math.max(1, deadline - Date.now()));
      if (m.exchangeId === exchangeId) return m;
    }
  }

  /**
   * Remote Passive Rendezvous (DeviceControl): ask the connected device (the Guard, already
   * authenticated) to wait for a joining device and splice it onto this TCP connection. Resolves once
   * the Guard sends RemoteConnectionComplete; from then on this connection talks to the joined device,
   * unauthenticated: call identifyJoinedDevice(), then establishPase() with its Entry Key.
   */
  async remotePassiveRendezvous(rendezvousSec: number, inactivitySec: number, onWaiting?: () => void): Promise<void> {
    if (!this.session) throw new Error('authenticate with the assisting device first');
    // The assisting device drops idle incoming connections after 15 s (OpenWeave's default) unless
    // connection monitoring is disabled, which also clears the idle timeout.
    await this.request(Profile.DeviceControl, DeviceControlMsg.DisableConnectionMonitor, Buffer.alloc(0));
    const ex = this.exchangeId++ & 0xffff;
    const req = Buffer.alloc(20); // rendezvous timeout, inactivity timeout, filter address (:: = any)
    req.writeUInt16LE(rendezvousSec, 0);
    req.writeUInt16LE(inactivitySec, 2);
    this.send(ex, Profile.DeviceControl, DeviceControlMsg.RemotePassiveRendezvous, req, true);
    await this.receiveOn(ex, 15000); // StatusReport success (receive() throws on failure)
    onWaiting?.();
    const m = await this.receiveOn(ex, (rendezvousSec + 15) * 1000);
    if (m.profileId !== Profile.DeviceControl || m.messageType !== DeviceControlMsg.RemoteConnectionComplete) {
      throw new Error(`unexpected rendezvous reply profile=0x${m.profileId.toString(16)} type=${m.messageType}`);
    }
    this.session = undefined;
    this.peerNodeId = ANY_NODE_ID;
  }

  /** After a rendezvous: unsecured Identify to the any-node id; adopts the device's node id as peer. */
  async identifyJoinedDevice(): Promise<{ nodeId: bigint; descriptor: Uint8Array }> {
    const ex = this.exchangeId++ & 0xffff;
    this.peerNodeId = ANY_NODE_ID;
    this.send(ex, Profile.DeviceDescription, 1, IDENTIFY_ANY, false);
    const m = await this.receiveOn(ex, 10000);
    if (m.profileId !== Profile.DeviceDescription || m.messageType !== 2) {
      throw new Error(`unexpected Identify reply profile=0x${m.profileId.toString(16)} type=${m.messageType}`);
    }
    if (m.sourceNodeId === undefined) throw new Error('Identify reply carries no source node id');
    this.peerNodeId = m.sourceNodeId;
    return { nodeId: m.sourceNodeId, descriptor: m.payload };
  }

  /** Encrypted request on a new exchange; resolves with the first reply on it. */
  async request(profileId: number, messageType: number, payload: Uint8Array, timeoutMs = 15000): Promise<WeaveMessage> {
    if (!this.session) throw new Error('no CASE session');
    const ex = this.exchangeId++ & 0xffff;
    this.send(ex, profileId, messageType, payload, true);
    for (;;) {
      const m = await this.receive(timeoutMs);
      if (m.exchangeId === ex) return m;
    }
  }

  close(): void {
    this.socket.end();
  }
}
