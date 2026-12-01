/**
 * Just enough IPv6/UDP to terminate the Weave tunnel in userspace (no TUN device).
 *
 * Packets inside the tunnel are plain IPv6 (40-byte header) carrying UDP to the Weave port.
 * Service endpoints live at fabric ULAs: fd<global id>:<subnet 5>:<node id ^ 0x0200…>.
 */

export const IPPROTO_UDP = 17;
export const WEAVE_SUBNET_SERVICE = 5;

export interface UdpPacket {
  src: Buffer; // 16 bytes
  dst: Buffer; // 16 bytes
  srcPort: number;
  dstPort: number;
  payload: Buffer;
  hopLimit: number;
}

/** Parse an IPv6 packet; returns undefined for non-UDP or malformed packets. */
export function parseUdp6(pkt: Uint8Array): UdpPacket | undefined {
  const b = Buffer.from(pkt.buffer, pkt.byteOffset, pkt.byteLength);
  if (b.length < 48 || b[0] >> 4 !== 6) return undefined;
  const payloadLen = b.readUInt16BE(4);
  if (b[6] !== IPPROTO_UDP || b.length < 40 + payloadLen || payloadLen < 8) return undefined;
  const udp = b.subarray(40, 40 + payloadLen);
  const udpLen = udp.readUInt16BE(4);
  if (udpLen < 8 || udpLen > udp.length) return undefined;
  return {
    src: b.subarray(8, 24),
    dst: b.subarray(24, 40),
    srcPort: udp.readUInt16BE(0),
    dstPort: udp.readUInt16BE(2),
    payload: udp.subarray(8, udpLen),
    hopLimit: b[7],
  };
}

function checksum(parts: Buffer[]): number {
  let sum = 0;
  for (const p of parts) {
    for (let i = 0; i + 1 < p.length; i += 2) sum += p.readUInt16BE(i);
    if (p.length & 1) sum += p[p.length - 1] << 8;
  }
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  const c = ~sum & 0xffff;
  return c === 0 ? 0xffff : c;
}

export function buildUdp6(src: Uint8Array, dst: Uint8Array, srcPort: number, dstPort: number, payload: Uint8Array, hopLimit = 64): Buffer {
  const udpLen = 8 + payload.length;
  const udp = Buffer.alloc(8);
  udp.writeUInt16BE(srcPort, 0);
  udp.writeUInt16BE(dstPort, 2);
  udp.writeUInt16BE(udpLen, 4);
  const pseudo = Buffer.alloc(40);
  Buffer.from(src).copy(pseudo, 0);
  Buffer.from(dst).copy(pseudo, 16);
  pseudo.writeUInt32BE(udpLen, 32);
  pseudo[39] = IPPROTO_UDP;
  // Payload starts at an even offset (8), so it can be summed as its own part.
  udp.writeUInt16BE(checksum([pseudo, udp, Buffer.from(payload)]), 6);

  const ip = Buffer.alloc(40);
  ip.writeUInt32BE(0x60000000, 0);
  ip.writeUInt16BE(udpLen, 4);
  ip[6] = IPPROTO_UDP;
  ip[7] = hopLimit;
  Buffer.from(src).copy(ip, 8);
  Buffer.from(dst).copy(ip, 24);
  return Buffer.concat([ip, udp, payload]);
}

/** Interface id of a Weave node: node id with the universal/local bit flipped (WeaveNodeIdToIPv6InterfaceId). */
export function nodeIdFromInterfaceId(addr: Uint8Array): bigint {
  return Buffer.from(addr).readBigUInt64BE(8) ^ 0x0200000000000000n;
}

export function subnetOf(addr: Uint8Array): number {
  return Buffer.from(addr).readUInt16BE(6);
}

export function formatIp6(addr: Uint8Array): string {
  const b = Buffer.from(addr);
  const words: string[] = [];
  for (let i = 0; i < 16; i += 2) words.push(b.readUInt16BE(i).toString(16));
  return words.join(':');
}
