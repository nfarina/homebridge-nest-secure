/**
 * Weave TLV codec (OpenWeave `src/lib/core/WeaveTLV*.cpp`).
 *
 * Wire format: one control byte = tag-control (high 3 bits) | element type (low 5 bits),
 * then the tag bytes, then length/value, all little-endian. Containers end with 0x18.
 *
 * Decoded elements keep their tag, type and integer width so that re-encoding a
 * decoded element reproduces the original bytes exactly. Builders omit the width,
 * and integers then take the smallest encoding, as OpenWeave's TLVWriter::Put does.
 */

/** Context tag (0–255), profile tag, or null for anonymous. */
export type Tag = null | number | ProfileTag;

/**
 * profile: null = implicit profile (tag control 0x80/0xA0), 0 = common profile (0x40/0x60),
 * anything else = fully qualified 32-bit profile id (vendor << 16 | profile number). On the wire a
 * fully qualified tag is vendor id (LE16) then profile number (LE16), as OpenWeave's TLV writer
 * does. It is not a single LE32; the NSR Python encoder gets this wrong.
 */
export interface ProfileTag {
  profile: number | null;
  tag: number;
}

export type IntWidth = 1 | 2 | 4 | 8;

export type TlvElement =
  | { tag: Tag; type: 'uint'; value: bigint; width?: IntWidth }
  | { tag: Tag; type: 'int'; value: bigint; width?: IntWidth }
  | { tag: Tag; type: 'bool'; value: boolean }
  | { tag: Tag; type: 'float'; value: number }
  | { tag: Tag; type: 'double'; value: number }
  | { tag: Tag; type: 'utf8'; value: string }
  | { tag: Tag; type: 'bytes'; value: Uint8Array }
  | { tag: Tag; type: 'null'; value: null }
  | { tag: Tag; type: 'struct' | 'array' | 'path'; value: TlvElement[] };

export type ContainerType = 'struct' | 'array' | 'path';

const T_INT = 0x00;
const T_UINT = 0x04;
const T_FALSE = 0x08;
const T_TRUE = 0x09;
const T_FLOAT = 0x0a;
const T_DOUBLE = 0x0b;
const T_UTF8 = 0x0c;
const T_BYTES = 0x10;
const T_NULL = 0x14;
const T_STRUCT = 0x15;
const T_ARRAY = 0x16;
const T_PATH = 0x17;
const T_END = 0x18;

const TC_ANON = 0x00;
const TC_CONTEXT = 0x20;
const TC_COMMON_2 = 0x40;
const TC_COMMON_4 = 0x60;
const TC_IMPLICIT_2 = 0x80;
const TC_IMPLICIT_4 = 0xa0;
const TC_FQ_6 = 0xc0;
const TC_FQ_8 = 0xe0;

const CONTAINER_CODES: Record<ContainerType, number> = { struct: T_STRUCT, array: T_ARRAY, path: T_PATH };

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

export const tlv = {
  uint: (tag: Tag, value: number | bigint, width?: IntWidth): TlvElement => ({ tag, type: 'uint', value: BigInt(value), width }),
  int: (tag: Tag, value: number | bigint, width?: IntWidth): TlvElement => ({ tag, type: 'int', value: BigInt(value), width }),
  bool: (tag: Tag, value: boolean): TlvElement => ({ tag, type: 'bool', value }),
  float: (tag: Tag, value: number): TlvElement => ({ tag, type: 'float', value }),
  double: (tag: Tag, value: number): TlvElement => ({ tag, type: 'double', value }),
  utf8: (tag: Tag, value: string): TlvElement => ({ tag, type: 'utf8', value }),
  bytes: (tag: Tag, value: Uint8Array): TlvElement => ({ tag, type: 'bytes', value }),
  null: (tag: Tag): TlvElement => ({ tag, type: 'null', value: null }),
  struct: (tag: Tag, children: TlvElement[]): TlvElement => ({ tag, type: 'struct', value: children }),
  array: (tag: Tag, children: TlvElement[]): TlvElement => ({ tag, type: 'array', value: children }),
  path: (tag: Tag, children: TlvElement[]): TlvElement => ({ tag, type: 'path', value: children }),
  profileTag: (profile: number | null, tag: number): ProfileTag => ({ profile, tag }),
};

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

class ByteWriter {
  private buf = new Uint8Array(256);
  private view = new DataView(this.buf.buffer);
  length = 0;

  private ensure(extra: number): void {
    if (this.length + extra <= this.buf.length) return;
    let size = this.buf.length * 2;
    while (size < this.length + extra) size *= 2;
    const next = new Uint8Array(size);
    next.set(this.buf.subarray(0, this.length));
    this.buf = next;
    this.view = new DataView(next.buffer);
  }

  u8(v: number): void {
    this.ensure(1);
    this.view.setUint8(this.length, v);
    this.length += 1;
  }
  u16(v: number): void {
    this.ensure(2);
    this.view.setUint16(this.length, v, true);
    this.length += 2;
  }
  u32(v: number): void {
    this.ensure(4);
    this.view.setUint32(this.length, v, true);
    this.length += 4;
  }
  u64(v: bigint): void {
    this.ensure(8);
    this.view.setBigUint64(this.length, v, true);
    this.length += 8;
  }
  i64(v: bigint): void {
    this.ensure(8);
    this.view.setBigInt64(this.length, v, true);
    this.length += 8;
  }
  f32(v: number): void {
    this.ensure(4);
    this.view.setFloat32(this.length, v, true);
    this.length += 4;
  }
  f64(v: number): void {
    this.ensure(8);
    this.view.setFloat64(this.length, v, true);
    this.length += 8;
  }
  raw(bytes: Uint8Array): void {
    this.ensure(bytes.length);
    this.buf.set(bytes, this.length);
    this.length += bytes.length;
  }
  result(): Uint8Array {
    return this.buf.slice(0, this.length);
  }
}

const WIDTH_BITS: Record<IntWidth, number> = { 1: 0, 2: 1, 4: 2, 8: 3 };

function minUnsignedWidth(v: bigint): IntWidth {
  if (v < 0n || v > 0xffffffffffffffffn) throw new RangeError(`unsigned TLV integer out of range: ${v}`);
  if (v <= 0xffn) return 1;
  if (v <= 0xffffn) return 2;
  if (v <= 0xffffffffn) return 4;
  return 8;
}

function minSignedWidth(v: bigint): IntWidth {
  if (v >= -0x80n && v <= 0x7fn) return 1;
  if (v >= -0x8000n && v <= 0x7fffn) return 2;
  if (v >= -0x80000000n && v <= 0x7fffffffn) return 4;
  if (v >= -0x8000000000000000n && v <= 0x7fffffffffffffffn) return 8;
  throw new RangeError(`signed TLV integer out of range: ${v}`);
}

function lengthWidth(len: number): IntWidth {
  if (len <= 0xff) return 1;
  if (len <= 0xffff) return 2;
  return 4;
}

function writeHead(w: ByteWriter, elemType: number, tag: Tag, implicitProfile: number | null, inArray: boolean): void {
  if (tag === null) {
    w.u8(TC_ANON | elemType);
    return;
  }
  if (inArray) throw new Error('TLV array elements must be anonymous');
  if (typeof tag === 'number') {
    if (!Number.isInteger(tag) || tag < 0 || tag > 0xff) throw new RangeError(`context tag out of range: ${tag}`);
    w.u8(TC_CONTEXT | elemType);
    w.u8(tag);
    return;
  }
  const { profile, tag: num } = tag;
  const small = num <= 0xffff;
  if (profile === null || (implicitProfile !== null && profile === implicitProfile)) {
    w.u8((small ? TC_IMPLICIT_2 : TC_IMPLICIT_4) | elemType);
  } else if (profile === 0) {
    w.u8((small ? TC_COMMON_2 : TC_COMMON_4) | elemType);
  } else {
    w.u8((small ? TC_FQ_6 : TC_FQ_8) | elemType);
    w.u16((profile >>> 16) & 0xffff); // vendor id
    w.u16(profile & 0xffff); // profile number
  }
  if (small) w.u16(num);
  else w.u32(num >>> 0);
}

function writeInt(w: ByteWriter, v: bigint, width: IntWidth, signed: boolean): void {
  if (width === 1) w.u8(Number(BigInt.asUintN(8, v)));
  else if (width === 2) w.u16(Number(BigInt.asUintN(16, v)));
  else if (width === 4) w.u32(Number(BigInt.asUintN(32, v)));
  else if (signed) w.i64(v);
  else w.u64(v);
}

function encodeInto(w: ByteWriter, el: TlvElement, implicitProfile: number | null, inArray: boolean): void {
  switch (el.type) {
    case 'uint':
    case 'int': {
      const signed = el.type === 'int';
      const min = signed ? minSignedWidth(el.value) : minUnsignedWidth(el.value);
      const width = el.width ?? min;
      if (width < min) throw new RangeError(`value ${el.value} does not fit in ${width} bytes`);
      writeHead(w, (signed ? T_INT : T_UINT) | WIDTH_BITS[width], el.tag, implicitProfile, inArray);
      writeInt(w, el.value, width, signed);
      return;
    }
    case 'bool':
      writeHead(w, el.value ? T_TRUE : T_FALSE, el.tag, implicitProfile, inArray);
      return;
    case 'float':
      writeHead(w, T_FLOAT, el.tag, implicitProfile, inArray);
      w.f32(el.value);
      return;
    case 'double':
      writeHead(w, T_DOUBLE, el.tag, implicitProfile, inArray);
      w.f64(el.value);
      return;
    case 'utf8':
    case 'bytes': {
      const data = el.type === 'utf8' ? new TextEncoder().encode(el.value) : el.value;
      const lw = lengthWidth(data.length);
      writeHead(w, (el.type === 'utf8' ? T_UTF8 : T_BYTES) | WIDTH_BITS[lw], el.tag, implicitProfile, inArray);
      writeInt(w, BigInt(data.length), lw, false);
      w.raw(data);
      return;
    }
    case 'null':
      writeHead(w, T_NULL, el.tag, implicitProfile, inArray);
      return;
    case 'struct':
    case 'array':
    case 'path':
      writeHead(w, CONTAINER_CODES[el.type], el.tag, implicitProfile, inArray);
      for (const child of el.value) encodeInto(w, child, implicitProfile, el.type === 'array');
      w.u8(T_END);
      return;
  }
}

export interface EncodeOptions {
  /** Profile id written as an implicit-profile tag (e.g. WDM dictionary keys). */
  implicitProfile?: number;
}

/** Encode one or more top-level elements back to back. */
export function encode(elements: TlvElement | TlvElement[], opts: EncodeOptions = {}): Uint8Array {
  const w = new ByteWriter();
  const list = Array.isArray(elements) ? elements : [elements];
  for (const el of list) encodeInto(w, el, opts.implicitProfile ?? null, false);
  return w.result();
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

export interface DecodeOptions {
  /** Profile id to report for implicit-profile tags (otherwise `profile: null`). */
  implicitProfile?: number;
}

class Reader {
  pos = 0;
  private readonly view: DataView;

  constructor(
    readonly buf: Uint8Array,
    private readonly implicitProfile: number | null,
  ) {
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  private need(n: number): void {
    if (this.pos + n > this.buf.length) throw new RangeError(`TLV truncated at offset ${this.pos} (need ${n} bytes)`);
  }
  u8(): number {
    this.need(1);
    return this.view.getUint8(this.pos++);
  }
  u16(): number {
    this.need(2);
    const v = this.view.getUint16(this.pos, true);
    this.pos += 2;
    return v;
  }
  u32(): number {
    this.need(4);
    const v = this.view.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }
  uintN(width: IntWidth): bigint {
    this.need(width);
    let v: bigint;
    if (width === 1) v = BigInt(this.view.getUint8(this.pos));
    else if (width === 2) v = BigInt(this.view.getUint16(this.pos, true));
    else if (width === 4) v = BigInt(this.view.getUint32(this.pos, true));
    else v = this.view.getBigUint64(this.pos, true);
    this.pos += width;
    return v;
  }
  intN(width: IntWidth): bigint {
    return BigInt.asIntN(width * 8, this.uintN(width));
  }
  bytes(n: number): Uint8Array {
    this.need(n);
    const out = this.buf.slice(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  f32(): number {
    this.need(4);
    const v = this.view.getFloat32(this.pos, true);
    this.pos += 4;
    return v;
  }
  f64(): number {
    this.need(8);
    const v = this.view.getFloat64(this.pos, true);
    this.pos += 8;
    return v;
  }

  private fqProfile(): number {
    const vendor = this.u16();
    return ((vendor << 16) | this.u16()) >>> 0;
  }

  tag(control: number): Tag {
    switch (control) {
      case TC_ANON:
        return null;
      case TC_CONTEXT:
        return this.u8();
      case TC_COMMON_2:
        return { profile: 0, tag: this.u16() };
      case TC_COMMON_4:
        return { profile: 0, tag: this.u32() };
      case TC_IMPLICIT_2:
        return { profile: this.implicitProfile, tag: this.u16() };
      case TC_IMPLICIT_4:
        return { profile: this.implicitProfile, tag: this.u32() };
      case TC_FQ_6: {
        const profile = this.fqProfile();
        return { profile, tag: this.u16() };
      }
      default: {
        const profile = this.fqProfile();
        return { profile, tag: this.u32() };
      }
    }
  }

  /** Returns null when the next byte is an end-of-container marker (consumed). */
  element(): TlvElement | null {
    const control = this.u8();
    const type = control & 0x1f;
    if (type === T_END) {
      if (control !== T_END) throw new Error('TLV end-of-container with a tag');
      return null;
    }
    const tag = this.tag(control & 0xe0);
    if (type <= 0x03) {
      const width = (1 << type) as IntWidth;
      return { tag, type: 'int', value: this.intN(width), width };
    }
    if (type <= 0x07) {
      const width = (1 << (type - T_UINT)) as IntWidth;
      return { tag, type: 'uint', value: this.uintN(width), width };
    }
    if (type === T_FALSE || type === T_TRUE) return { tag, type: 'bool', value: type === T_TRUE };
    if (type === T_FLOAT) return { tag, type: 'float', value: this.f32() };
    if (type === T_DOUBLE) return { tag, type: 'double', value: this.f64() };
    if (type >= T_UTF8 && type <= 0x13) {
      const isUtf8 = type < T_BYTES;
      const lw = (1 << ((type - (isUtf8 ? T_UTF8 : T_BYTES)) & 0x3)) as IntWidth;
      const len = this.uintN(lw);
      if (len > BigInt(this.buf.length)) throw new RangeError(`TLV string length ${len} exceeds buffer`);
      const data = this.bytes(Number(len));
      return isUtf8 ? { tag, type: 'utf8', value: new TextDecoder('utf-8', { fatal: false }).decode(data) } : { tag, type: 'bytes', value: data };
    }
    if (type === T_NULL) return { tag, type: 'null', value: null };
    if (type === T_STRUCT || type === T_ARRAY || type === T_PATH) {
      const children: TlvElement[] = [];
      for (;;) {
        if (this.pos >= this.buf.length) throw new RangeError('TLV container not terminated');
        const child = this.element();
        if (child === null) break;
        children.push(child);
      }
      const ctype: ContainerType = type === T_STRUCT ? 'struct' : type === T_ARRAY ? 'array' : 'path';
      return { tag, type: ctype, value: children };
    }
    throw new Error(`unsupported TLV element type 0x${type.toString(16)} at offset ${this.pos - 1}`);
  }
}

/** Decode every top-level element in `data`. */
export function decodeAll(data: Uint8Array, opts: DecodeOptions = {}): TlvElement[] {
  const r = new Reader(data, opts.implicitProfile ?? null);
  const out: TlvElement[] = [];
  while (r.pos < data.length) {
    const el = r.element();
    if (el === null) throw new Error(`unexpected TLV end-of-container at offset ${r.pos - 1}`);
    out.push(el);
  }
  return out;
}

/** Decode exactly one top-level element; trailing bytes are an error. */
export function decode(data: Uint8Array, opts: DecodeOptions = {}): TlvElement {
  const all = decodeAll(data, opts);
  if (all.length !== 1) throw new Error(`expected 1 top-level TLV element, found ${all.length}`);
  return all[0];
}

// ---------------------------------------------------------------------------
// Accessors
// ---------------------------------------------------------------------------

function tagEquals(a: Tag, b: Tag): boolean {
  if (a === null || b === null || typeof a === 'number' || typeof b === 'number') return a === b;
  return a.profile === b.profile && a.tag === b.tag;
}

/** Find a child of a container by tag (context tag number or profile tag). */
export function field(container: TlvElement, tag: Tag): TlvElement | undefined {
  if (container.type !== 'struct' && container.type !== 'array' && container.type !== 'path') return undefined;
  return container.value.find((c) => tagEquals(c.tag, tag));
}

/** Integer value of an element as bigint, or undefined if it is not an integer. */
export function asBigInt(el: TlvElement | undefined): bigint | undefined {
  return el && (el.type === 'uint' || el.type === 'int') ? el.value : undefined;
}

/** Integer value as a JS number; throws if it would lose precision. */
export function asNumber(el: TlvElement | undefined): number | undefined {
  const v = asBigInt(el);
  if (v === undefined) return undefined;
  if (v > BigInt(Number.MAX_SAFE_INTEGER) || v < BigInt(Number.MIN_SAFE_INTEGER)) {
    throw new RangeError(`TLV integer ${v} exceeds JS safe integer range; use asBigInt`);
  }
  return Number(v);
}

/** Compact TLV dump for diagnostics: {tag:value,…}, [a,b], bytes as hex. */
export function fmtTlv(el: TlvElement): string {
  const t = el.tag === null || el.tag === undefined ? '' : typeof el.tag === 'object' ? `${el.tag.tag}:` : `${el.tag}:`;
  const v = el.value as unknown;
  if (el.type === 'struct' || el.type === 'path') return `${t}{${(v as TlvElement[]).map(fmtTlv).join(',')}}`;
  if (el.type === 'array') return `${t}[${(v as TlvElement[]).map(fmtTlv).join(',')}]`;
  if (v instanceof Uint8Array) return `${t}0x${Buffer.from(v).toString('hex')}`;
  if (typeof v === 'bigint') return `${t}${v > 0xffffffffn ? '0x' + v.toString(16) : v}`;
  return `${t}${String(v)}`;
}
