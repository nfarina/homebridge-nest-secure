/**
 * Service Directory ServiceEndpointResponse (ServiceDirectory.h), as NSR's directory sends it
 * (wyse_owner_service_v2.cpp HandleDirectoryQuery), which the Guard accepted in M0.
 *
 *   control: 0x40 (time fields present) | entry count (≤ 15)
 *   entry:   0x40 (host/port list) | 1 · endpoint id LE64 · host flags (0x00, or 0x08 = port present) ·
 *            host length · host · [port LE16]
 *   time:    server time ms LE64 · processing time ms LE32
 */
import { WEAVE_PORT } from './constants';

export interface DirectoryEntry {
  endpointId: bigint;
  host: string;
  port: number;
}

export function encodeServiceEndpointResponse(entries: DirectoryEntry[], nowMs = Date.now()): Buffer {
  if (entries.length > 15) throw new RangeError('at most 15 directory entries');
  const parts: Buffer[] = [Buffer.from([0x40 | entries.length])];
  for (const e of entries) {
    const host = Buffer.from(e.host, 'utf8');
    if (host.length > 255) throw new RangeError('host name too long');
    const head = Buffer.alloc(11);
    head[0] = 0x40 | 1;
    head.writeBigUInt64LE(e.endpointId, 1);
    head[9] = e.port === WEAVE_PORT ? 0x00 : 0x08;
    head[10] = host.length;
    parts.push(head, host);
    if (e.port !== WEAVE_PORT) {
      const port = Buffer.alloc(2);
      port.writeUInt16LE(e.port);
      parts.push(port);
    }
  }
  const time = Buffer.alloc(12);
  time.writeBigUInt64LE(BigInt(nowMs), 0);
  time.writeUInt32LE(1, 8);
  parts.push(time);
  return Buffer.concat(parts);
}

export function decodeServiceEndpointResponse(buf: Uint8Array): { entries: DirectoryEntry[]; timeMs?: bigint } {
  const b = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  const control = b[0];
  const count = control & 0x0f;
  let p = 1;
  const entries: DirectoryEntry[] = [];
  for (let i = 0; i < count; i++) {
    const type = b[p++];
    if ((type & 0xc0) !== 0x40) throw new Error('only host/port list entries are supported');
    const endpointId = b.readBigUInt64LE(p);
    p += 8;
    for (let j = 0; j < (type & 0x07); j++) {
      const flags = b[p++];
      const len = b[p++];
      const host = b.subarray(p, p + len).toString('utf8');
      p += len;
      if (flags & 0x04) p += 1; // suffix index
      let port = WEAVE_PORT;
      if (flags & 0x08) {
        port = b.readUInt16LE(p);
        p += 2;
      }
      if (j === 0) entries.push({ endpointId, host, port });
    }
  }
  const timeMs = control & 0x40 ? b.readBigUInt64LE(p) : undefined;
  return { entries, timeMs };
}
