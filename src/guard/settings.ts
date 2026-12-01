/**
 * Settings the service publishes to the Guard over WDM (the Guard subscribes to them).
 *
 * Ported trait-for-trait from NSR BuildServiceSettingsNotification, which the real Guard accepts:
 * part 1 = application keys, PINs, schedules, peers, NFC tokens, timezone, setup state, arm/alarm
 * timing, motion, bypass, Assistant, and per Detect its location and chime; part 2 = intrusion rules
 * (including each Detect's motion and open/close rules).
 */
import { encryptPasscodeConfig2, KeyId } from '../weave/appkeys';
import { dataElement, dictKey } from '../weave/wdm';
import { tlv, type TlvElement } from '../weave/tlv';
import { detectChimeElement, detectLocatedElement, type DetectSettings } from '../detect/settings';

export interface GuardDetect {
  nodeId: bigint;
  settings: DetectSettings;
  /** From the Detect's identity trait when known (NSR hardcodes 8 / "1.3-2"). */
  productId?: number;
  softwareVersion?: string;
}

export interface GuardUser {
  /** Dictionary key, stable per user (1, 2, …). */
  key: number;
  userId: bigint;
  /** 4–8 digits. */
  pin: string;
  enabled: boolean;
}

export interface GuardKeys {
  /** 36 bytes, read from the Guard (GetFabricConfig over access-token CASE). */
  fabricSecret: Buffer;
  /** Service-generated 32-byte keys, published in ApplicationKeysTrait. */
  epochKey: Buffer;
  masterKeyPhysical: Buffer;
  masterKeyStructure: Buffer;
  masterKeyControl: Buffer;
}

export interface GuardSettings {
  users: GuardUser[];
  timezone: string;
  utcOffsetMinutes: number;
  exitAllowanceSec: number;
  prealarmAwaySec: number;
  prealarmHomeSec: number;
  armingRequiresAuth: boolean;
  motionDetectionEnabled: boolean;
  homeMotionEnabled: boolean;
  awayMotionEnabled: boolean;
  homeGlassBreakEnabled: boolean;
  awayGlassBreakEnabled: boolean;
  microphoneEnabled: boolean;
  bypassFeatureEnabled: boolean;
  appConfigComplete: boolean;
  deviceReady: boolean;
  detects: GuardDetect[];
  keys: GuardKeys;
}

export const Trait = {
  ApplicationKeys: 0x0000001d,
  UserPincodesSettings: 0x00000e01,
  UserScheduleSettings: 0x00000d02,
  PeerDevicesSettings: 0x00001301,
  UserNfcTokenSettings: 0x00000e0f,
  TimeZone: 0x00001103,
  ConfigurationDone: 0x00001401,
  SecurityArmSettings: 0x235a0304,
  SecurityAlarmingSettings: 0x235a0302,
  AmbientMotionSettings: 0x235a020b,
  SecurityIntrusionSettings: 0x235a0212,
  BypassSettings: 0x235a030c,
  GoogleAssistantSettings: 0x235a0802,
} as const;

/** Key id NSR uses for passcodes: client root key, epoch key 1, master key 1 (physical access). */
export const PASSCODE_KEY_ID = KeyId.rotating(KeyId.ClientRootKey, KeyId.epoch(1), KeyId.groupMaster(1));

const MASTER_KEYS = [
  { globalId: 0x235a0001, shortId: 1, name: 'masterKeyPhysical' },
  { globalId: 0x235a0002, shortId: 2, name: 'masterKeyStructure' },
  { globalId: 0x235a0004, shortId: 4, name: 'masterKeyControl' },
] as const;

/** RESOURCE_TYPE_USER (2) as LE16 followed by the user id as LE64. */
function userResource(userId: bigint): Buffer {
  const b = Buffer.alloc(10);
  b.writeUInt16LE(2, 0);
  b.writeBigUInt64LE(userId, 2);
  return b;
}

const emptyDict = (profile: number, res: bigint, ver: bigint) => dataElement(profile, res, ver, [tlv.struct(1, [])]);

export function passcodeNonce(dataVersion: bigint, key: number): number {
  const n = (((Number(dataVersion & 0xffffffffn) ^ 0x5a3c96a5) >>> 0) + key) >>> 0;
  return n === 0 ? 1 : n;
}

/** ApplicationKeysTrait: epoch key 1 and the group master keys (sent to the Guard and to each Detect). */
export function applicationKeysElement(keys: GuardKeys, resource: bigint, ver: bigint): TlvElement {
  return dataElement(Trait.ApplicationKeys, resource, ver, [
    tlv.array(1, [tlv.struct(null, [tlv.uint(1, 1), tlv.int(2, 1700000000000n), tlv.bytes(3, keys.epochKey)])]),
    tlv.array(2, MASTER_KEYS.map((m) => tlv.struct(null, [tlv.uint(1, m.globalId), tlv.uint(2, m.shortId), tlv.bytes(3, keys[m.name])]))),
  ]);
}

export function buildSettingsElements(cfg: GuardSettings, guard: bigint, ver: bigint, part: 1 | 2): TlvElement[] {
  const els: TlvElement[] = [];
  const users = cfg.users.filter((u) => /^\d{4,8}$/.test(u.pin));
  const detects = [...cfg.detects].sort((a, b) => (a.nodeId < b.nodeId ? -1 : a.nodeId > b.nodeId ? 1 : 0));

  if (part === 1) {
    els.push(applicationKeysElement(cfg.keys, guard, ver));

    if (users.length) {
      els.push(
        dataElement(Trait.UserPincodesSettings, guard, ver, [
          tlv.struct(
            1,
            users.map((u) =>
              tlv.struct(dictKey(u.key), [
                tlv.bytes(1, userResource(u.userId)),
                tlv.bytes(
                  2,
                  encryptPasscodeConfig2(PASSCODE_KEY_ID, passcodeNonce(ver, u.key), Buffer.from(u.pin, 'utf8'), {
                    fabricSecret: cfg.keys.fabricSecret,
                    epochKey: cfg.keys.epochKey,
                    masterKey: cfg.keys.masterKeyPhysical,
                  }),
                ),
                tlv.bool(3, u.enabled),
              ]),
            ),
          ),
        ]),
        dataElement(Trait.UserScheduleSettings, guard, ver, [
          tlv.struct(
            1,
            users.map((u) => tlv.struct(dictKey(u.key), [tlv.bytes(1, userResource(u.userId)), tlv.array(2, []), tlv.array(3, [])])),
          ),
        ]),
      );
    } else {
      els.push(emptyDict(Trait.UserScheduleSettings, guard, ver));
    }

    els.push(
      detects.length
        ? dataElement(Trait.PeerDevicesSettings, guard, ver, [
            tlv.struct(
              1,
              detects.map((d, i) =>
                tlv.struct(dictKey(i + 1), [
                  tlv.uint(1, d.nodeId),
                  tlv.utf8(2, 'nest.resource.NestDetectResource'),
                  tlv.uint(3, 9050), // Nest vendor id
                  tlv.uint(4, d.productId ?? 8),
                  tlv.utf8(5, d.softwareVersion ?? '1.3-2'),
                  tlv.bool(6, true),
                ]),
              ),
            ),
          ])
        : emptyDict(Trait.PeerDevicesSettings, guard, ver),
      emptyDict(Trait.UserNfcTokenSettings, guard, ver),
      dataElement(Trait.TimeZone, guard, ver, [
        tlv.utf8(1, cfg.timezone),
        tlv.array(3, [tlv.struct(null, [tlv.int(1, 0), tlv.int(2, cfg.utcOffsetMinutes)])]),
      ]),
      dataElement(Trait.ConfigurationDone, guard, ver, [tlv.bool(1, cfg.appConfigComplete), tlv.bool(2, cfg.deviceReady)]),
      dataElement(Trait.SecurityArmSettings, guard, ver, [tlv.uint(1, cfg.exitAllowanceSec), tlv.bool(2, cfg.armingRequiresAuth)]),
      dataElement(Trait.SecurityAlarmingSettings, guard, ver, [tlv.uint(1, cfg.prealarmAwaySec), tlv.uint(2, cfg.prealarmHomeSec)]),
      dataElement(Trait.AmbientMotionSettings, guard, ver, [tlv.bool(1, cfg.motionDetectionEnabled)]),
      dataElement(Trait.BypassSettings, guard, ver, [tlv.bool(1, cfg.bypassFeatureEnabled)]),
      dataElement(Trait.GoogleAssistantSettings, guard, ver, [tlv.bool(1, false)]),
    );
    for (const d of detects) els.push(detectLocatedElement(d.nodeId, ver, d.settings), detectChimeElement(d.nodeId, ver, d.settings));
  } else {
    // Intrusion rules: factType 52 glass break, 8 hub ambient motion, 9 hub moved; security level
    // states 2,3 = home (SL1), 5,6 = away (SL2); action 2 = prealarm, 1 = none.
    const rules: TlvElement[] = [];
    const add = (node: bigint, state: number, fact: number, enabled: boolean) =>
      rules.push(tlv.struct(dictKey(rules.length + 1), [tlv.uint(1, node), tlv.uint(2, state), tlv.uint(3, fact), tlv.uint(4, enabled ? 2 : 1)]));
    const homeGlass = cfg.microphoneEnabled && cfg.homeGlassBreakEnabled;
    const awayGlass = cfg.microphoneEnabled && cfg.awayGlassBreakEnabled;
    const homeMotion = cfg.motionDetectionEnabled && cfg.homeMotionEnabled;
    const awayMotion = cfg.motionDetectionEnabled && cfg.awayMotionEnabled;
    const SL1 = [2, 3];
    const SL2 = [5, 6];
    for (let i = 0; i < 2; i++) {
      add(guard, SL1[i], 52, homeGlass);
      add(guard, SL2[i], 52, awayGlass);
    }
    for (let i = 0; i < 2; i++) {
      add(guard, SL1[i], 8, homeMotion);
      add(guard, SL1[i], 9, homeMotion);
      add(guard, SL2[i], 8, awayMotion);
      add(guard, SL2[i], 9, awayMotion);
    }
    // Per Detect: remote motion (7); open door (1) / window (4) only when a mode is excluded.
    for (const d of detects) {
      const ds = d.settings;
      for (let i = 0; i < 2; i++) {
        add(d.nodeId, SL1[i], 7, cfg.motionDetectionEnabled && ds.motionEnabled && cfg.homeMotionEnabled && ds.homeEnabled);
        add(d.nodeId, SL2[i], 7, cfg.motionDetectionEnabled && ds.motionEnabled && cfg.awayMotionEnabled && ds.awayEnabled);
      }
      if (!ds.homeEnabled || !ds.awayEnabled) {
        const open = ds.placement === 'window' ? 4 : 1;
        for (let i = 0; i < 2; i++) {
          add(d.nodeId, SL1[i], open, ds.homeEnabled);
          add(d.nodeId, SL2[i], open, ds.awayEnabled);
        }
      }
    }
    els.push(dataElement(Trait.SecurityIntrusionSettings, guard, ver, [tlv.bool(3, cfg.motionDetectionEnabled), tlv.struct(4, rules)]));
  }
  return els;
}
