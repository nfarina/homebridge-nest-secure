/**
 * Weave message layer and exchange header (WeaveMessageLayer.cpp, WeaveExchangeMgr.cpp).
 *
 *   header field (LE16): flags 0x0F0F | encryption type << 4 | message version << 12
 *   message id (LE32) · [source node id (LE64)] · [dest node id (LE64)] · [key id (LE16) if encrypted]
 *   payload = exchange header + application payload  (encrypted: payload ‖ HMAC-SHA1, AES-128-CTR)
 *
 * Integrity (AES128CTRSHA1): HMAC-SHA1(integrity key, src LE64 ‖ dst LE64 ‖ [V2: masked header
 * field LE16 ‖ msg id LE32] ‖ plaintext payload). Absent node ids are taken from context, as OpenWeave
 * does: source = connection peer, destination = local node.
 */
import { aes128ctr, constantTimeEqual, hmacSha1 } from './crypto';

export const HeaderFlag = {
  DestNodeId: 0x0100,
  SourceNodeId: 0x0200,
  TunneledData: 0x0400,
  MsgCounterSyncReq: 0x0800,
} as const;

const FLAGS_MASK = 0x0f0f;
const RESERVED_FLAGS = FLAGS_MASK & ~(HeaderFlag.DestNodeId | HeaderFlag.SourceNodeId | HeaderFlag.TunneledData | HeaderFlag.MsgCounterSyncReq);
const HMAC_HEADER_MASK = ~(HeaderFlag.DestNodeId | HeaderFlag.SourceNodeId | HeaderFlag.MsgCounterSyncReq) & 0xffff;

export const ExchangeFlag = { Initiator: 0x1, AckId: 0x2, NeedsAck: 0x4 } as const;

export const EncryptionType = { None: 0, AES128CTRSHA1: 1 } as const;

export interface SessionKeys {
  dataKey: Uint8Array; // 16 bytes
  integrityKey: Uint8Array; // 20 bytes
}

export interface ExchangeHeader {
  exchangeFlags: number;
  messageType: number;
  exchangeId: number;
  profileId: number;
  ackMessageId?: number;
}

export interface WeaveMessage extends ExchangeHeader {
  version: 1 | 2;
  messageId: number;
  /** Present in the header only if set. */
  sourceNodeId?: bigint;
  destNodeId?: bigint;
  /** Extra header flags beyond node id presence (TunneledData, MsgCounterSyncReq). */
  extraFlags?: number;
  encryptionType: number;
  keyId: number;
  payload: Uint8Array;
}

export interface NodeContext {
  /** Used when the message omits the source node id (TCP peer). */
  peerNodeId: bigint;
  /** Used when the message omits the destination node id. */
  localNodeId: bigint;
}

function encodeExchangeHeader(h: ExchangeHeader): Buffer {
  const hasAck = (h.exchangeFlags & ExchangeFlag.AckId) !== 0;
  const b = Buffer.alloc(8 + (hasAck ? 4 : 0));
  b[0] = (1 << 4) | (h.exchangeFlags & 0x0f);
  b[1] = h.messageType;
  b.writeUInt16LE(h.exchangeId & 0xffff, 2);
  b.writeUInt32LE(h.profileId >>> 0, 4);
  if (hasAck) b.writeUInt32LE((h.ackMessageId ?? 0) >>> 0, 8);
  return b;
}

function decodeExchangeHeader(b: Buffer): { header: ExchangeHeader; payload: Buffer } {
  if (b.length < 8) throw new Error('exchange header truncated');
  const version = b[0] >> 4;
  if (version !== 1) throw new Error(`unsupported exchange header version ${version}`);
  const exchangeFlags = b[0] & 0x0f;
  let off = 8;
  let ackMessageId: number | undefined;
  if (exchangeFlags & ExchangeFlag.AckId) {
    if (b.length < 12) throw new Error('exchange header ack id truncated');
    ackMessageId = b.readUInt32LE(8);
    off = 12;
  }
  return {
    header: { exchangeFlags, messageType: b[1], exchangeId: b.readUInt16LE(2), profileId: b.readUInt32LE(4), ackMessageId },
    payload: b.subarray(off),
  };
}

function headerField(m: WeaveMessage): number {
  let flags = m.extraFlags ?? 0;
  if (m.sourceNodeId !== undefined) flags |= HeaderFlag.SourceNodeId;
  if (m.destNodeId !== undefined) flags |= HeaderFlag.DestNodeId;
  return (flags & FLAGS_MASK) | ((m.encryptionType & 0xf) << 4) | ((m.version & 0xf) << 12);
}

function integrity(key: Uint8Array, m: WeaveMessage, hf: number, src: bigint, dst: bigint, plaintext: Uint8Array): Buffer {
  const ids = Buffer.alloc(16);
  ids.writeBigUInt64LE(src, 0);
  ids.writeBigUInt64LE(dst, 8);
  if (m.version === 2) {
    const v2 = Buffer.alloc(6);
    v2.writeUInt16LE(hf & HMAC_HEADER_MASK, 0);
    v2.writeUInt32LE(m.messageId >>> 0, 2);
    return hmacSha1(key, ids, v2, plaintext);
  }
  return hmacSha1(key, ids, plaintext);
}

/** Encode a message (without TCP length prefix). `keys` required when encryptionType is AES128CTRSHA1. */
export function encodeMessage(m: WeaveMessage, ctx: NodeContext, keys?: SessionKeys): Buffer {
  const hf = headerField(m);
  const head: Buffer[] = [Buffer.alloc(6)];
  head[0].writeUInt16LE(hf, 0);
  head[0].writeUInt32LE(m.messageId >>> 0, 2);
  if (m.sourceNodeId !== undefined) {
    const b = Buffer.alloc(8);
    b.writeBigUInt64LE(m.sourceNodeId);
    head.push(b);
  }
  if (m.destNodeId !== undefined) {
    const b = Buffer.alloc(8);
    b.writeBigUInt64LE(m.destNodeId);
    head.push(b);
  }
  // Tunneled data (V2, TunneledData flag) carries a raw payload with no exchange header.
  const tunneled = ((m.extraFlags ?? 0) & HeaderFlag.TunneledData) !== 0;
  const plaintext = tunneled ? Buffer.from(m.payload) : Buffer.concat([encodeExchangeHeader(m), m.payload]);
  if (m.encryptionType === EncryptionType.None) return Buffer.concat([...head, plaintext]);
  if (m.encryptionType !== EncryptionType.AES128CTRSHA1 || !keys) throw new Error('encryption requested without session keys');

  const keyId = Buffer.alloc(2);
  keyId.writeUInt16LE(m.keyId & 0xffff);
  // The local node is the source of an outgoing message.
  const src = m.sourceNodeId ?? ctx.localNodeId;
  const dst = m.destNodeId ?? ctx.peerNodeId;
  const mic = integrity(keys.integrityKey, m, hf, src, dst, plaintext);
  const ciphertext = aes128ctr(keys.dataKey, src, m.messageId, Buffer.concat([plaintext, mic]));
  return Buffer.concat([...head, keyId, ciphertext]);
}

export interface DecodedHeader {
  version: 1 | 2;
  headerField: number;
  messageId: number;
  sourceNodeId?: bigint;
  destNodeId?: bigint;
  extraFlags: number;
  encryptionType: number;
  keyId: number;
  /** Encrypted or plaintext payload (exchange header + application payload [+ MIC]). */
  body: Buffer;
}

export function decodeHeader(buf: Uint8Array): DecodedHeader {
  const b = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  if (b.length < 6) throw new Error('message shorter than header');
  const hf = b.readUInt16LE(0);
  if (hf & RESERVED_FLAGS) throw new Error(`reserved header flags set: 0x${hf.toString(16)}`);
  const version = (hf >> 12) & 0xf;
  if (version !== 1 && version !== 2) throw new Error(`unsupported message version ${version}`);
  const encryptionType = (hf >> 4) & 0xf;
  let off = 6;
  const need = (n: number) => {
    if (off + n > b.length) throw new Error('message header truncated');
  };
  let sourceNodeId: bigint | undefined;
  let destNodeId: bigint | undefined;
  if (hf & HeaderFlag.SourceNodeId) {
    need(8);
    sourceNodeId = b.readBigUInt64LE(off);
    off += 8;
  }
  if (hf & HeaderFlag.DestNodeId) {
    need(8);
    destNodeId = b.readBigUInt64LE(off);
    off += 8;
  }
  let keyId = 0;
  if (encryptionType !== EncryptionType.None) {
    need(2);
    keyId = b.readUInt16LE(off);
    off += 2;
  }
  return {
    version,
    headerField: hf,
    messageId: b.readUInt32LE(2),
    sourceNodeId,
    destNodeId,
    extraFlags: hf & (HeaderFlag.TunneledData | HeaderFlag.MsgCounterSyncReq),
    encryptionType,
    keyId,
    body: b.subarray(off),
  };
}

/** Decrypt/verify (if needed); returns the plaintext payload (exchange header + payload, or tunneled data). */
export function openPayload(h: DecodedHeader, ctx: NodeContext, keys?: SessionKeys): Buffer {
  let plaintext: Buffer;
  if (h.encryptionType === EncryptionType.None) {
    plaintext = h.body;
  } else if (h.encryptionType === EncryptionType.AES128CTRSHA1) {
    if (!keys) throw new Error(`no session keys for key id 0x${h.keyId.toString(16)}`);
    if (h.body.length < 1 + 20) throw new Error('encrypted message too short');
    const src = h.sourceNodeId ?? ctx.peerNodeId;
    const dst = h.destNodeId ?? ctx.localNodeId;
    const clear = aes128ctr(keys.dataKey, src, h.messageId, h.body);
    plaintext = clear.subarray(0, clear.length - 20);
    const mic = clear.subarray(clear.length - 20);
    const expected = integrity(keys.integrityKey, { version: h.version, messageId: h.messageId } as WeaveMessage, h.headerField, src, dst, plaintext);
    if (!constantTimeEqual(mic, expected)) throw new Error('message integrity check failed');
  } else {
    throw new Error(`unsupported encryption type ${h.encryptionType}`);
  }
  return plaintext;
}

/** Decrypt/verify (if needed) and split off the exchange header. Not for tunneled data (see openPayload). */
export function openMessage(h: DecodedHeader, ctx: NodeContext, keys?: SessionKeys): WeaveMessage {
  const plaintext = openPayload(h, ctx, keys);
  if (h.extraFlags & HeaderFlag.TunneledData) throw new Error('tunneled data has no exchange header; use openPayload');
  const { header, payload } = decodeExchangeHeader(plaintext);
  return {
    ...header,
    version: h.version,
    messageId: h.messageId,
    sourceNodeId: h.sourceNodeId,
    destNodeId: h.destNodeId,
    extraFlags: h.extraFlags,
    encryptionType: h.encryptionType,
    keyId: h.keyId,
    payload,
  };
}

// ---------------------------------------------------------------------------
// TCP framing: each message is prefixed with its length (LE16).
// ---------------------------------------------------------------------------

export function frameTcp(message: Uint8Array): Buffer {
  const len = Buffer.alloc(2);
  len.writeUInt16LE(message.length);
  return Buffer.concat([len, message]);
}

export class TcpDeframer {
  private buf = Buffer.alloc(0);

  /** Feed received bytes; returns complete messages. */
  push(chunk: Uint8Array): Buffer[] {
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : Buffer.from(chunk);
    const out: Buffer[] = [];
    while (this.buf.length >= 2) {
      const len = this.buf.readUInt16LE(0);
      if (this.buf.length < 2 + len) break;
      out.push(this.buf.subarray(2, 2 + len));
      this.buf = this.buf.subarray(2 + len);
    }
    return out;
  }
}

// ---------------------------------------------------------------------------
// Common profile StatusReport: profile id (LE32) ‖ status code (LE16)
// ---------------------------------------------------------------------------

export function encodeStatusReport(profileId: number, statusCode: number): Buffer {
  const b = Buffer.alloc(6);
  b.writeUInt32LE(profileId >>> 0, 0);
  b.writeUInt16LE(statusCode, 4);
  return b;
}

export function decodeStatusReport(payload: Uint8Array): { profileId: number; statusCode: number } {
  const b = Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength);
  if (b.length < 6) throw new Error('status report truncated');
  return { profileId: b.readUInt32LE(0), statusCode: b.readUInt16LE(4) };
}
