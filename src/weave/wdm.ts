/**
 * Weave Data Management (WDM "Next", profile 0x0B) messages, as exchanged with a Nest Guard
 * (encodings follow NSR wyse_owner_service_v2.cpp, which the Guard accepts).
 *
 *   SubscribeRequest  0x24  {1: subscription id?, 2: timeout min, 3: timeout max, 20: [path…], 21: [version…], 4: all events}
 *   SubscribeResponse 0x25  {1: subscription id, 2: timeout}
 *   SubscribeConfirm  0x27  (keepalive; answered with a StatusReport)
 *   Notification      0x28  {1: subscription id, 10: [data element…], 23: [event…]}
 *     data element = {1: path{1: {1: resource id, 2: profile id | [profile id, schema version]}}, 2: data version, 10: data}
 *   CustomCommand     0x2A request/response (M3)
 */
import { asBigInt, asNumber, decode, encode, field, tlv, type Tag, type TlvElement } from './tlv';

export const PROFILE_WDM = 0x0000000b;

export const WdmMsg = {
  SubscribeRequest: 0x24,
  SubscribeResponse: 0x25,
  SubscribeCancelRequest: 0x26,
  SubscribeConfirmRequest: 0x27,
  NotificationRequest: 0x28,
  CustomCommandRequest: 0x29,
  CustomCommandResponse: 0x2a,
} as const;

export interface TraitPath {
  profileId: number;
  resourceId?: bigint;
  schemaVersion?: number;
}

export interface DataElement extends TraitPath {
  dataVersion?: bigint;
  /** Tags below the trait root that `data` replaces; empty when it is the whole trait. */
  subPath: Tag[];
  /** The trait data container (or the value at `subPath`). */
  data?: TlvElement;
}

const sameTag = (a: Tag, b: Tag) =>
  a === b || (typeof a === 'object' && typeof b === 'object' && a !== null && b !== null && a.profile === b.profile && a.tag === b.tag);

/**
 * Applies a data element to the stored trait: a whole-trait element replaces it; a partial one (the
 * Guard sends e.g. only field 2 of its issue trait when a door opens) replaces just that field.
 */
export function mergeTrait(base: TlvElement | undefined, subPath: Tag[], data: TlvElement): TlvElement {
  if (!subPath.length) return data;
  const [head, ...rest] = subPath;
  const children = base?.type === 'struct' ? base.value : [];
  const old = children.find((c) => sameTag(c.tag, head));
  const value = { ...mergeTrait(old, rest, data), tag: head } as TlvElement;
  return tlv.struct(base?.tag ?? null, old ? children.map((c) => (c === old ? value : c)) : [...children, value]);
}

export interface SubscribeRequest {
  subscriptionId?: bigint;
  timeoutMin?: number;
  timeoutMax?: number;
  paths: TraitPath[];
}

export interface Notification {
  subscriptionId?: bigint;
  dataElements: DataElement[];
  events: TlvElement[];
}

/** Dictionary keys use implicit-profile tags (profile = kWeaveProfile_DictionaryKey). */
export const dictKey = (n: number) => ({ profile: null, tag: n });

function parseInstance(path: TlvElement | undefined): TraitPath | undefined {
  const inst = path?.type === 'path' ? path.value.find((c) => c.tag === 1) : undefined;
  if (!inst) return undefined;
  const prof = field(inst, 2);
  let profileId: number | undefined;
  let schemaVersion: number | undefined;
  if (prof?.type === 'uint') profileId = Number(prof.value);
  else if (prof?.type === 'array') {
    profileId = asNumber(prof.value[0]);
    schemaVersion = asNumber(prof.value[1]);
  }
  if (profileId === undefined) return undefined;
  return { profileId, resourceId: asBigInt(field(inst, 1)), schemaVersion };
}

export function parseSubscribeRequest(payload: Uint8Array): SubscribeRequest {
  const root = decode(payload);
  const paths = field(root, 20);
  return {
    subscriptionId: asBigInt(field(root, 1)),
    timeoutMin: asNumber(field(root, 2)),
    timeoutMax: asNumber(field(root, 3)),
    paths: paths?.type === 'array' ? paths.value.map(parseInstance).filter((p): p is TraitPath => !!p) : [],
  };
}

export function encodeSubscribeRequest(subscriptionId: bigint, profiles: number[], timeoutMin = 30, timeoutMax = 120): Buffer {
  return Buffer.from(
    encode(
      tlv.struct(null, [
        tlv.uint(1, subscriptionId),
        tlv.uint(2, timeoutMin),
        tlv.uint(3, timeoutMax),
        tlv.array(20, profiles.map((p) => tlv.path(null, [tlv.struct(1, [tlv.uint(2, p)])]))),
        tlv.bool(4, true),
      ]),
    ),
  );
}

export function encodeSubscribeResponse(subscriptionId: bigint, timeoutSec: number): Buffer {
  return Buffer.from(encode(tlv.struct(null, [tlv.uint(1, subscriptionId), tlv.uint(2, timeoutSec)])));
}

export function parseSubscribeResponse(payload: Uint8Array): { subscriptionId?: bigint; timeout?: number } {
  const root = decode(payload);
  return { subscriptionId: asBigInt(field(root, 1)), timeout: asNumber(field(root, 2)) };
}

/** A service-published data element: path {resource id, profile}, data version, data structure. */
export function dataElement(profileId: number, resourceId: bigint, dataVersion: bigint, data: TlvElement[]): TlvElement {
  return tlv.struct(null, [
    tlv.path(1, [tlv.struct(1, [tlv.uint(1, resourceId), tlv.uint(2, profileId)])]),
    tlv.uint(2, dataVersion),
    tlv.struct(10, data),
  ]);
}

export function encodeNotification(subscriptionId: bigint, dataElements: TlvElement[]): Buffer {
  return Buffer.from(
    encode(tlv.struct(null, [tlv.uint(1, subscriptionId), tlv.array(10, dataElements)]), { implicitProfile: undefined }),
  );
}

export function parseNotification(payload: Uint8Array): Notification {
  const root = decode(payload);
  const list = field(root, 10);
  const events = field(root, 23);
  const dataElements: DataElement[] = [];
  if (list?.type === 'array') {
    for (const el of list.value) {
      const path = field(el, 1);
      const p = parseInstance(path);
      if (!p) continue;
      // The instance comes first; the elements after it name fields below the trait root (field 1 also has tag 1).
      const subPath = path?.type === 'path' ? path.value.slice(path.value.findIndex((c) => c.tag === 1) + 1).map((c) => c.tag) : [];
      dataElements.push({ ...p, dataVersion: asBigInt(field(el, 2)), subPath, data: field(el, 10) });
    }
  }
  return {
    subscriptionId: asBigInt(field(root, 1)),
    dataElements,
    events: events?.type === 'array' ? events.value : [],
  };
}

/**
 * CustomCommandRequest (NSR BuildCustomCommandRequest):
 *   {1: path{1: {1: resource id, 2: [profile id, schema version] (or profile id if v1)}}, 2: command type, 20: args{…}}
 */
export function encodeCustomCommand(resourceId: bigint, profileId: number, schemaVersion: number, commandType: number, args: TlvElement[]): Buffer {
  const profile = schemaVersion > 1 ? tlv.array(2, [tlv.uint(null, profileId), tlv.uint(null, schemaVersion)]) : tlv.uint(2, profileId);
  return Buffer.from(
    encode(tlv.struct(null, [tlv.path(1, [tlv.struct(1, [tlv.uint(1, resourceId), profile])]), tlv.uint(2, commandType), tlv.struct(20, args)])),
  );
}
