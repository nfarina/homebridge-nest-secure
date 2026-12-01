/**
 * Settings the service publishes to a Nest Detect when it subscribes (NSR BuildDetectSettingsNotification):
 *   part 1: ApplicationKeysTrait, DeviceLocatedSettingsTrait, AmbientMotionSettingsTrait
 *   part 2: SecurityOpenCloseSettingsTrait (Quiet Open), PathlightSettingsTrait, AmbientMotionAlgoSettingsTrait
 */
import { dataElement } from '../weave/wdm';
import { tlv, type TlvElement } from '../weave/tlv';
import { applicationKeysElement, type GuardKeys } from '../guard/settings';

export const DetectSettingsTrait = {
  DeviceLocatedSettings: 0x235a2103,
  AmbientMotionSettings: 0x235a020b,
  OpenCloseSettings: 0x235a0211,
  PathlightSettings: 0x235a020f,
  AmbientMotionAlgoSettings: 0x235a0204,
  /** Published to the Guard, one per Detect (resource = the Detect). */
  ChimeSettings: 0x235a0250,
} as const;

export type Placement = 'door' | 'window' | 'wall';

export interface DetectSettings {
  /** Shown in HomeKit and used as the Detect's fixture label. */
  name: string;
  placement: Placement;
  /** Room label ("where"). */
  room: string;
  motionEnabled: boolean;
  /** Quiet Open button (lets you open a door without the alarm while armed). */
  quietOpenEnabled: boolean;
  /** 1 off, 2 low, 3 medium, 4 high. */
  pathlightBrightness: 1 | 2 | 3 | 4;
  petRejection: boolean;
  /** Guard chime when it opens: 0 off, 1 or 2 = chime sound. */
  chime: 0 | 1 | 2;
  /** Opening it (door/window) alarms in Home / Away. */
  homeEnabled: boolean;
  awayEnabled: boolean;
}

/**
 * DeviceLocatedSettingsTrait for a Detect; the Detect and the Guard both get it. The spoken annotations
 * (tags 3/6/8) are what the Guard says aloud ("Back door is open"); without them it says no name.
 */
export function detectLocatedElement(detect: bigint, ver: bigint, d: DetectSettings): TlvElement {
  const where = WHERE_SPOKEN[d.room.trim().toLowerCase()];
  const fixture = fixtureSpokenId(d, where);
  return dataElement(DetectSettingsTrait.DeviceLocatedSettings, detect, ver, [
    tlv.bytes(2, annotation(BigInt(where ?? 0))),
    ...(fixture === undefined ? [] : [tlv.bytes(3, annotation(fixture))]),
    tlv.struct(4, FIXTURE[d.placement]),
    tlv.utf8(5, d.room),
    ...(where === undefined ? [] : [tlv.array(6, [tlv.bytes(null, annotation(BigInt(where)))])]),
    tlv.utf8(7, d.name),
    ...(fixture === undefined ? [] : [tlv.array(8, [tlv.bytes(null, annotation(fixture))])]),
  ]);
}

/** Room names the Guard can speak, as predefined "where" annotation ids. */
const WHERE_SPOKEN: Record<string, number> = {
  entryway: 0, basement: 1, hallway: 2, den: 3, attic: 4, 'master bedroom': 5, downstairs: 6, garage: 7,
  'kids room': 8, bathroom: 9, kitchen: 10, 'family room': 11, 'living room': 12, bedroom: 13, office: 14,
  upstairs: 15, 'dining room': 16, 'guest house': 21, shed: 22, 'guest room': 26,
};

/** Predefined fixture annotation for the name ("Back Door"), else "<room> door/window" (NSR ResolveFixtureSpokenAnnotationId). */
function fixtureSpokenId(d: DetectSettings, where: number | undefined): bigint | undefined {
  const n = d.name.toLowerCase();
  const door = n.includes('door');
  if (door && n.includes('front')) return 0x01008001n;
  if (door && n.includes('back')) return 0x01008000n;
  if (door && n.includes('side')) return 0x01008002n;
  if (n.includes('closet')) return 0x01000019n;
  if (n.includes('patio')) return 0x01000018n;
  if (n.includes('deck')) return 0x01000017n;
  if (door && n.includes('garage')) return 0x01000007n;
  if (where === undefined) return undefined;
  if (d.placement === 'door') return 0x01000000n | BigInt(where);
  if (d.placement === 'window') return 0x01010000n | BigInt(where);
  return undefined;
}

/** SecurityChimeSettingsTrait (to the Guard, resource = the Detect): {1: enabled, 2: sound}. */
export function detectChimeElement(detect: bigint, ver: bigint, d: DetectSettings): TlvElement {
  return dataElement(DetectSettingsTrait.ChimeSettings, detect, ver, d.chime ? [tlv.bool(1, true), tlv.uint(2, d.chime)] : [tlv.bool(1, false)]);
}

/** Major fixture type (1 door, 2 window, 3 wall) with NSR's default minor type in its own tag. */
const FIXTURE: Record<Placement, TlvElement[]> = {
  door: [tlv.uint(1, 1), tlv.uint(2, 2)],
  window: [tlv.uint(1, 2), tlv.uint(3, 1)],
  wall: [tlv.uint(1, 3), tlv.uint(4, 1)],
};

/** RESOURCE_TYPE_ANNOTATION (7) as LE16, then the annotation id as LE64. */
function annotation(id: bigint): Buffer {
  const b = Buffer.alloc(10);
  b.writeUInt16LE(7, 0);
  b.writeBigUInt64LE(id, 2);
  return b;
}

export function buildDetectSettingsElements(keys: GuardKeys, detect: bigint, ver: bigint, part: 1 | 2, d: DetectSettings): TlvElement[] {
  if (part === 1) {
    return [
      applicationKeysElement(keys, detect, ver),
      detectLocatedElement(detect, ver, d),
      dataElement(DetectSettingsTrait.AmbientMotionSettings, detect, ver, [tlv.bool(1, d.motionEnabled)]),
    ];
  }
  return [
    dataElement(DetectSettingsTrait.OpenCloseSettings, detect, ver, [tlv.bool(1, d.quietOpenEnabled)]),
    dataElement(DetectSettingsTrait.PathlightSettings, detect, ver, [tlv.uint(1, d.pathlightBrightness)]),
    dataElement(DetectSettingsTrait.AmbientMotionAlgoSettings, detect, ver, [tlv.uint(1, d.petRejection ? 2 : 1)]),
  ];
}
