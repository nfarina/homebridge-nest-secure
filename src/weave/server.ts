/**
 * Weave service: TCP listener, Weave tunnel termination and the Service Directory.
 *
 * The Guard keeps a TCP connection to the Tunnel endpoint, opens a tunnel (TunnelOpenV2) and then
 * sends everything else (CASE with Router, pairing, WDM, time sync, BDX) as IPv6/UDP packets inside
 * tunneled-data messages. We terminate those in userspace: packets to a service endpoint ULA on the
 * Weave port become a UDP "flow" transport on the node; replies are wrapped back the same way.
 */
import { createServer, type Server, type Socket } from 'node:net';
import type { EndpointCredentials } from './cert';
import { CommonStatus, Profile, ServiceDirectoryMsg, ServiceEndpoint, WEAVE_PORT } from './constants';
import { encodeServiceEndpointResponse, type DirectoryEntry } from './directory';
import { buildUdp6, formatIp6, nodeIdFromInterfaceId, parseUdp6, subnetOf, WEAVE_SUBNET_SERVICE } from './ipv6';
import { encodeMessage, EncryptionType, frameTcp, HeaderFlag, TcpDeframer, type WeaveMessage } from './message';
import { hex, WeaveNode, type Inbound, type Logger, type Transport } from './node';
import type { CaseSession } from './case';
import { decodePairDeviceToAccount, PROFILE_SERVICE_PROVISIONING, ProvisioningMsg } from '../enroll/provisioning';

export const TunnelMsg = {
  Open: 0x01,
  RouteUpdate: 0x02,
  Close: 0x03,
  Reconnect: 0x04,
  OpenV2: 0x07,
  Liveness: 0x08,
} as const;
const PROFILE_TUNNELING = 0x00000012;
const TUNNEL_HEADER_V1 = 0x01;

export interface WeaveServerOptions {
  credentialsFor(endpointId: bigint): EndpointCredentials | undefined;
  directoryEntries(): DirectoryEntry[];
  allowedPeers?: Set<bigint>;
  acceptTunneledPeer?: (peer: bigint) => boolean;
  log: Logger;
  /** Called when a node opens its tunnel (fabric id from TunnelOpenV2, peer IP from the connection). */
  onTunnelOpen?(info: { peerNodeId: bigint; fabricId?: bigint; remoteAddress?: string; session: CaseSession }): void;
}

class TcpConnection implements Transport {
  readonly kind = 'tcp' as const;
  readonly description: string;
  readonly remoteAddress?: string;
  peerNodeId?: bigint;
  tunnel?: { session: CaseSession; flows: Map<string, Transport> };
  private readonly deframer = new TcpDeframer();

  constructor(
    readonly socket: Socket,
    private readonly server: WeaveServer,
  ) {
    this.description = `tcp ${socket.remoteAddress}:${socket.remotePort}`;
    this.remoteAddress = socket.remoteAddress?.replace(/^::ffff:/, '');
    socket.on('data', (d: Buffer) => {
      for (const m of this.deframer.push(d)) this.server.onTcpMessage(this, m);
    });
  }

  send(wire: Buffer): void {
    if (!this.socket.destroyed) this.socket.write(frameTcp(wire));
  }
}

export class WeaveServer {
  readonly node: WeaveNode;
  private readonly servers: Server[] = [];
  /**
   * The newest tunnel connection from each border gateway (by its node id). The Guard reopens its tunnel
   * on a new TCP connection from time to time and keeps using the sessions it already has inside it, so
   * flows created on an older connection must send through this one.
   */
  private readonly tunnels = new Map<bigint, TcpConnection>();

  constructor(private readonly opts: WeaveServerOptions) {
    this.node = new WeaveNode({ credentialsFor: opts.credentialsFor, allowedPeers: opts.allowedPeers, acceptTunneledPeer: opts.acceptTunneledPeer, log: opts.log });
    this.node.handle(Profile.ServiceDirectory, (inb) => this.onDirectory(inb));
    this.node.handle(PROFILE_TUNNELING, (inb) => this.onTunnelControl(inb));
    this.node.handle(PROFILE_SERVICE_PROVISIONING, (inb) => this.onPairing(inb));
  }

  get log(): Logger {
    return this.opts.log;
  }

  listenTcp(port: number, host?: string): Promise<void> {
    const srv = createServer((socket) => {
      const conn = new TcpConnection(socket, this);
      this.log.debug(`${conn.description}: connected (:${port})`);
      socket.on('error', (e) => this.log.debug(`${conn.description}: ${e.message}`));
      socket.on('close', () => {
        this.log.debug(`${conn.description}: closed${conn.tunnel ? ' (tunnel down)' : ''}`);
        if (conn.tunnel && this.tunnels.get(conn.tunnel.session.peerNodeId) === conn) this.tunnels.delete(conn.tunnel.session.peerNodeId);
        this.node.dropSessionsFor(conn);
      });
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

  /** @internal */
  onTcpMessage(conn: TcpConnection, raw: Buffer): void {
    const tunneled = this.node.receive(raw, conn, ServiceEndpoint.Directory);
    if (tunneled) this.onTunneledPacket(conn, tunneled.tunneled, tunneled.session);
  }

  // -------------------------------------------------------------------------
  // Service Directory
  // -------------------------------------------------------------------------

  private onDirectory(inb: Inbound): void {
    if (inb.msg.messageType !== ServiceDirectoryMsg.ServiceEndpointQuery) return;
    if (!inb.session) {
      this.log.warn(`${inb.transport.description}: unauthenticated directory query refused`);
      inb.status(Profile.Common, CommonStatus.AccessDenied, { plaintext: true });
      return;
    }
    const entries = this.opts.directoryEntries();
    inb.reply(Profile.ServiceDirectory, ServiceDirectoryMsg.ServiceEndpointResponse, encodeServiceEndpointResponse(entries));
    this.log.info(`directory answered ${hex(inb.peerNodeId)}`);
  }

  // -------------------------------------------------------------------------
  // Pairing endpoint: the Guard confirms its account binding during RegisterServicePairAccount.
  // CASE has already authenticated it against the allowlist, so we accept.
  // -------------------------------------------------------------------------

  private onPairing(inb: Inbound): void {
    if (inb.msg.messageType === ProvisioningMsg.UnpairDeviceFromAccount) {
      this.log.info(`Guard ${hex(inb.peerNodeId)} unpaired from its account`);
      inb.status(Profile.Common, CommonStatus.Success);
      return;
    }
    if (inb.msg.messageType !== ProvisioningMsg.PairDeviceToAccount) {
      inb.status(Profile.Common, CommonStatus.UnsupportedMessage);
      return;
    }
    if (!inb.session) {
      inb.status(Profile.Common, CommonStatus.AccessDenied, { plaintext: true });
      return;
    }
    try {
      const m = decodePairDeviceToAccount(inb.msg.payload);
      this.log.info(`Guard ${hex(inb.peerNodeId)} paired to account "${m.accountId}" (fabric ${m.fabricId.toString(16).padStart(16, '0')})`);
      inb.status(Profile.Common, CommonStatus.Success);
    } catch (e) {
      this.log.warn(`bad PairDeviceToAccount: ${(e as Error).message}`);
      inb.status(Profile.Common, CommonStatus.BadRequest);
    }
  }

  // -------------------------------------------------------------------------
  // Tunnel
  // -------------------------------------------------------------------------

  private onTunnelControl(inb: Inbound): void {
    const conn = inb.transport as TcpConnection;
    if (!inb.session || inb.transport.kind !== 'tcp') {
      inb.status(Profile.Common, CommonStatus.AccessDenied, { plaintext: true });
      return;
    }
    const p = Buffer.from(inb.msg.payload);
    switch (inb.msg.messageType) {
      case TunnelMsg.OpenV2:
      case TunnelMsg.Open: {
        let info = '';
        if (inb.msg.messageType === TunnelMsg.OpenV2 && p.length >= 6) {
          const roles = ['?', 'border gateway', 'standalone', 'mobile'];
          info = ` role=${roles[p[0]] ?? p[0]} type=${p[1]} srcIntf=${p[2]} liveness=${p[3]}/${p.readUInt16LE(4)}s`;
        }
        conn.tunnel = { session: inb.session, flows: new Map() };
        this.tunnels.set(inb.session.peerNodeId, conn);
        // TunnelOpenV2: role, type, src interface, liveness strategy (1 byte each), liveness timeout LE16, fabric id LE64, routes…
        const fabricOff = inb.msg.messageType === TunnelMsg.OpenV2 ? 6 : 0;
        const fabricId = p.length >= fabricOff + 8 ? p.readBigUInt64LE(fabricOff) : undefined;
        this.log.info(`tunnel open from ${hex(inb.peerNodeId)}${info}${fabricId ? ` fabric=${fabricId.toString(16)}` : ''} (${conn.description})`);
        inb.status(Profile.Common, CommonStatus.Success);
        this.opts.onTunnelOpen?.({ peerNodeId: inb.peerNodeId, fabricId, remoteAddress: conn.remoteAddress, session: inb.session });
        break;
      }
      case TunnelMsg.RouteUpdate:
      case TunnelMsg.Liveness:
      case TunnelMsg.Reconnect:
        this.log.debug(`tunnel control ${inb.msg.messageType} from ${hex(inb.peerNodeId)}`);
        inb.status(Profile.Common, CommonStatus.Success);
        break;
      case TunnelMsg.Close:
        this.log.info(`tunnel closed by ${hex(inb.peerNodeId)}`);
        if (conn.tunnel && this.tunnels.get(conn.tunnel.session.peerNodeId) === conn) this.tunnels.delete(conn.tunnel.session.peerNodeId);
        conn.tunnel = undefined;
        inb.status(Profile.Common, CommonStatus.Success);
        break;
      default:
        inb.status(Profile.Common, CommonStatus.UnsupportedMessage);
    }
  }

  private onTunneledPacket(conn: TcpConnection, payload: Buffer, session: CaseSession): void {
    if (!conn.tunnel) {
      conn.tunnel = { session, flows: new Map() };
      if (!this.tunnels.has(session.peerNodeId)) this.tunnels.set(session.peerNodeId, conn);
    }
    if (payload[0] !== TUNNEL_HEADER_V1) {
      this.log.warn(`${conn.description}: unknown tunnel header version ${payload[0]}`);
      return;
    }
    const pkt = parseUdp6(payload.subarray(1));
    if (!pkt) {
      this.log.debug(`${conn.description}: non-UDP tunneled packet (${payload.length - 1} bytes) dropped`);
      return;
    }
    if (subnetOf(pkt.dst) !== WEAVE_SUBNET_SERVICE || pkt.dstPort !== WEAVE_PORT) {
      this.log.debug(`tunneled UDP ${formatIp6(pkt.src)}.${pkt.srcPort} → ${formatIp6(pkt.dst)}.${pkt.dstPort} not for us; dropped`);
      return;
    }
    const flowKey = `${pkt.src.toString('hex')}.${pkt.srcPort}>${pkt.dst.toString('hex')}`;
    let flow = conn.tunnel.flows.get(flowKey);
    if (!flow) {
      const gateway = conn.tunnel.session.peerNodeId;
      const src = Buffer.from(pkt.dst);
      const dst = Buffer.from(pkt.src);
      const dstPort = pkt.srcPort;
      flow = {
        kind: 'udp',
        viaTunnel: true,
        // Inside the tunnel the source node id is usually omitted: it is implied by the IPv6 interface id.
        peerNodeId: nodeIdFromInterfaceId(pkt.src),
        description: `tun ${formatIp6(dst)}.${dstPort}→${src.readUInt16BE(14).toString(16)}`,
        send: (wire: Buffer) => this.sendTunneled(this.tunnels.get(gateway) ?? conn, buildUdp6(src, dst, WEAVE_PORT, dstPort, wire)),
      };
      conn.tunnel.flows.set(flowKey, flow);
    }
    this.node.receive(pkt.payload, flow, nodeIdFromInterfaceId(pkt.dst));
  }

  private sendTunneled(conn: TcpConnection, ipPacket: Buffer): void {
    const tun = conn.tunnel;
    if (!tun) return;
    const msg: WeaveMessage = {
      version: 2,
      messageId: this.node.allocMessageId(),
      sourceNodeId: tun.session.localNodeId,
      destNodeId: tun.session.peerNodeId,
      extraFlags: HeaderFlag.TunneledData,
      encryptionType: EncryptionType.AES128CTRSHA1,
      keyId: tun.session.keyId,
      exchangeFlags: 0,
      messageType: 0,
      exchangeId: 0,
      profileId: 0,
      payload: Buffer.concat([Buffer.from([TUNNEL_HEADER_V1]), ipPacket]),
    };
    const ctx = { localNodeId: tun.session.localNodeId, peerNodeId: tun.session.peerNodeId };
    conn.send(encodeMessage(msg, ctx, tun.session.keys));
  }
}

export { ServiceEndpoint };
