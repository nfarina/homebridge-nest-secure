/**
 * The service side of each Nest Detect's WDM conversation. Detects reach us through the Guard's tunnel
 * (WRM over UDP) and follow the same pattern as the Guard (NSR HandleWdm… detect path):
 *
 *   Detect → SubscribeRequest (its settings traits) on exchange E
 *   us     → Notification part 1 (keys, location, motion on/off) ← StatusReport
 *   us     → Notification part 2 (Quiet Open, pathlight, motion algorithm) ← StatusReport
 *   us     → SubscribeResponse; then SubscribeRequest for its live traits on a new exchange
 *   Detect → Notifications (trait data + events: open/close, motion, tamper, button)
 */
import { EventEmitter } from 'node:events';
import { randomInt } from 'node:crypto';
import { CommonMsg, CommonStatus, Profile } from '../weave/constants';
import { decodeStatusReport } from '../weave/message';
import type { CaseSession } from '../weave/case';
import { hex, type Inbound, type Transport, type WeaveNode } from '../weave/node';
import {
  mergeTrait,
  encodeCustomCommand,
  encodeNotification,
  encodeSubscribeRequest,
  encodeSubscribeResponse,
  parseNotification,
  parseSubscribeRequest,
  parseSubscribeResponse,
  PROFILE_WDM,
  WdmMsg,
} from '../weave/wdm';
import { asBigInt, asNumber, decode, field, fmtTlv, tlv, type TlvElement } from '../weave/tlv';
import type { GuardKeys } from '../guard/settings';
import { buildDetectSettingsElements, type DetectSettings } from './settings';

/** NSR kDetectLiveTraits. */
export const DETECT_LIVE_TRAITS = [0x00000017, 0x0000001c, 0x00000e07, 0x235a0201, 0x235a0205, 0x235a020a, 0x235a0214, 0x235a2104];

export const DetectTrait = {
  BatteryPowerSource: 0x0000001c,
  Tamper: 0x00000e07,
  AmbientMotion: 0x235a0201,
  OpenClose: 0x235a020a,
  Button: 0x235a0214,
  InstallationState: 0x235a0205,
  /** Hourly battery samples (events): {1: volts Q14, 2: °C ×100, 3: temperature-compensated volts Q14, 4: ESR Ω Q12}. */
  BatteryAlgoLog: 0x235a0240,
} as const;

/** DetectInstallationStateTrait test modes (NSR /detects/<id>/test-mode). */
export const DetectTestMode = { idle: 1, placementGuidance: 2, openCloseTest: 3, pirTest: 4 } as const;

/** How long a motion event keeps HomeKit's MotionDetected on. */
const MOTION_HOLD_MS = 30000;
/** Least time between automatic open/close calibrations of one Detect. */
const CALIBRATE_RETRY_MS = 60 * 60 * 1000;
/** Time in each calibration step. */
const CALIBRATE_STEP_MS = 5000;

/** A battery sample from BatteryAlgoLogTrait (fixed-point scales from NSR). */
export interface DetectBattery {
  volts: number;
  ohms?: number;
  /** When the Detect took the sample (ms since epoch). */
  atMs: number;
}

export interface DetectState {
  nodeId: bigint;
  online: boolean;
  open?: boolean;
  /** When the open/close reading we hold was taken (ms since epoch), from the Detect or the Guard. */
  openAtMs?: number;
  motion: boolean;
  tampered?: boolean;
  /** Its open/close sensor needs an openCloseTest (it reports 3 after losing power). */
  uncalibrated?: boolean;
  battery?: DetectBattery;
  /** BatteryPowerSourceTrait replacement indicator: 1 not needed, 2 soon, 3 now. */
  batteryReplace?: number;
  lastSeenMs?: number;
  traits: Map<number, TlvElement>;
}

interface Link {
  transport: Transport;
  session: CaseSession;
  localNodeId: bigint;
  version: 1 | 2;
  subscriptionId: bigint;
}

export interface DetectHubEvents {
  state: [state: DetectState];
  /** A Detect we have no configuration for talked to us. */
  unknown: [nodeId: bigint];
}

export class DetectHub extends EventEmitter<DetectHubEvents> {
  readonly detects = new Map<bigint, DetectState>();
  private readonly links = new Map<bigint, Link>();
  private readonly motionTimers = new Map<bigint, NodeJS.Timeout>();
  private readonly calibratedAt = new Map<bigint, number>();
  private dataVersion = BigInt(Date.now());

  constructor(
    private readonly node: WeaveNode,
    private readonly keys: () => GuardKeys | undefined,
    private readonly settingsFor: (nodeId: bigint) => DetectSettings,
    /** True to log every raw Detect notification at info level (diagnostics). */
    private readonly verbose: () => boolean = () => false,
  ) {
    super();
  }

  private get log() {
    return this.node.log;
  }

  stateOf(nodeId: bigint): DetectState {
    let s = this.detects.get(nodeId);
    if (!s) {
      s = { nodeId, online: false, motion: false, traits: new Map() };
      this.detects.set(nodeId, s);
    }
    return s;
  }

  /** Unsolicited WDM message from a node that is not the Guard. */
  onUnsolicited(inb: Inbound): void {
    const id = inb.peerNodeId;
    const s = this.stateOf(id);
    s.lastSeenMs = Date.now();
    switch (inb.msg.messageType) {
      case WdmMsg.SubscribeRequest:
        return this.onSubscribeRequest(inb);
      case WdmMsg.NotificationRequest:
        this.applyNotification(id, inb.msg.payload);
        return inb.status(Profile.Common, CommonStatus.Success);
      case WdmMsg.SubscribeConfirmRequest:
        return inb.status(Profile.Common, CommonStatus.Success);
      case WdmMsg.SubscribeCancelRequest:
        this.log.info(`Detect ${hex(id)} cancelled its subscription`);
        return inb.status(Profile.Common, CommonStatus.Success);
      default:
        this.log.info(`WDM message type 0x${inb.msg.messageType.toString(16)} from Detect ${hex(id)} not handled`);
    }
  }

  private onSubscribeRequest(inb: Inbound): void {
    if (!inb.session) return;
    const id = inb.peerNodeId;
    const req = parseSubscribeRequest(inb.msg.payload);
    const timeout = Math.max(req.timeoutMin ?? 0, Math.min(120, req.timeoutMax ?? 120));
    const subscriptionId = req.subscriptionId ?? BigInt(randomInt(0x1000, 0x7fffffff));
    this.links.set(id, { transport: inb.transport, session: inb.session, localNodeId: inb.localNodeId, version: inb.msg.version, subscriptionId });
    this.log.info(`Detect ${hex(id)} subscribed to ${req.paths.length} settings traits (sub 0x${subscriptionId.toString(16)}): ${req.paths.map((p) => `0x${p.profileId.toString(16)}${p.schemaVersion ? 'v' + p.schemaVersion : ''}${p.resourceId !== undefined && p.resourceId !== id ? '@' + p.resourceId.toString(16) : ''}`).join(' ')}`);

    const keys = this.keys();
    const finish = (reply: (p: number, t: number, b: Buffer) => void) => {
      reply(PROFILE_WDM, WdmMsg.SubscribeResponse, encodeSubscribeResponse(subscriptionId, timeout));
      this.subscribeToDetect(id);
    };
    if (!keys) {
      this.log.warn(`no application keys yet (fabric secret unread); answering Detect ${hex(id)} without settings`);
      finish((p, t, b) => inb.reply(p, t, b));
      return;
    }
    const d = this.settingsFor(id);
    const ver = ++this.dataVersion;
    const ex = inb.msg.exchangeId;
    let part = 1;
    inb.reply(PROFILE_WDM, WdmMsg.NotificationRequest, encodeNotification(subscriptionId, buildDetectSettingsElements(keys, id, ver, 1, d)));
    this.node.onExchange(id, ex, false, (next) => {
      if (!this.isSuccess(next, id, `settings part ${part}`)) {
        // NSR answers the subscription anyway; the Detect keeps working with what it has.
        this.node.endExchange(id, ex, false);
        finish((p, t, b) => next.reply(p, t, b));
        return;
      }
      if (part === 1) {
        part = 2;
        next.reply(PROFILE_WDM, WdmMsg.NotificationRequest, encodeNotification(subscriptionId, buildDetectSettingsElements(keys, id, ver, 2, d)));
        return;
      }
      this.node.endExchange(id, ex, false);
      this.log.info(`settings delivered to Detect ${hex(id)} ("${d.name}", data version ${ver})`);
      finish((p, t, b) => next.reply(p, t, b));
    });
  }

  private isSuccess(inb: Inbound, id: bigint, what: string): boolean {
    if (inb.msg.profileId === Profile.Common && inb.msg.messageType === CommonMsg.StatusReport) {
      const s = decodeStatusReport(inb.msg.payload);
      if (s.statusCode === CommonStatus.Success) return true;
      this.log.warn(`Detect ${hex(id)} rejected ${what}: profile 0x${s.profileId.toString(16)} code 0x${s.statusCode.toString(16)}`);
      return false;
    }
    this.log.warn(`unexpected reply from Detect ${hex(id)} to ${what}: profile 0x${inb.msg.profileId.toString(16)} type ${inb.msg.messageType}`);
    return false;
  }

  private subscribeToDetect(id: bigint): void {
    const link = this.links.get(id);
    if (!link) return;
    let initial = 0;
    this.node.startExchange(
      {
        transport: link.transport,
        peerNodeId: id,
        localNodeId: link.localNodeId,
        session: link.session,
        version: link.version,
        profileId: PROFILE_WDM,
        messageType: WdmMsg.SubscribeRequest,
        payload: encodeSubscribeRequest(link.subscriptionId, DETECT_LIVE_TRAITS),
      },
      (inb) => {
        if (inb.msg.profileId === PROFILE_WDM && inb.msg.messageType === WdmMsg.NotificationRequest) {
          initial++;
          this.applyNotification(id, inb.msg.payload, true);
          inb.status(Profile.Common, CommonStatus.Success);
        } else if (inb.msg.profileId === PROFILE_WDM && inb.msg.messageType === WdmMsg.SubscribeResponse) {
          parseSubscribeResponse(inb.msg.payload);
          this.node.endExchange(id, inb.msg.exchangeId, true);
          const s = this.stateOf(id);
          s.online = true;
          this.log.info(`subscribed to Detect ${hex(id)} (${initial} initial notifications): ${this.describe(s)}`);
          this.emit('state', s);
        } else if (inb.msg.profileId === Profile.Common && inb.msg.messageType === CommonMsg.StatusReport) {
          const st = decodeStatusReport(inb.msg.payload);
          this.log.warn(`Detect ${hex(id)} refused our subscription: profile 0x${st.profileId.toString(16)} code 0x${st.statusCode.toString(16)}`);
          this.node.endExchange(id, inb.msg.exchangeId, true);
        }
      },
    );
  }

  /** DetectInstallationStateTrait command 1 (schema v1): enter a test mode. */
  setTestMode(id: bigint, mode: keyof typeof DetectTestMode, timeoutMs = 30000): Promise<void> {
    return this.command(id, DetectTrait.InstallationState, 1, 1, [tlv.uint(1, DetectTestMode[mode])], `test mode "${mode}"`, timeoutMs);
  }

  /** Send a WDM custom command to a Detect; resolves on success. */
  command(id: bigint, trait: number, schemaVersion: number, type: number, args: TlvElement[], what: string, timeoutMs = 30000): Promise<void> {
    const link = this.links.get(id);
    if (!link) return Promise.reject(new Error(`Detect ${hex(id)} is not connected`));
    const mode = what;
    const payload = encodeCustomCommand(id, trait, schemaVersion, type, args);
    return new Promise((resolve, reject) => {
      let exchangeId = 0;
      const timer = setTimeout(() => {
        this.node.endExchange(id, exchangeId, true);
        reject(new Error(`Detect ${hex(id)} did not answer ${mode}`));
      }, timeoutMs);
      exchangeId = this.node.startExchange(
        {
          transport: link.transport,
          peerNodeId: id,
          localNodeId: link.localNodeId,
          session: link.session,
          version: link.version,
          profileId: PROFILE_WDM,
          messageType: WdmMsg.CustomCommandRequest,
          payload,
        },
        (inb) => {
          clearTimeout(timer);
          this.node.endExchange(id, inb.msg.exchangeId, true);
          if (inb.msg.profileId === PROFILE_WDM && inb.msg.messageType === WdmMsg.CustomCommandResponse) {
            this.log.info(`Detect ${hex(id)} accepted ${mode}: ${fmtTlv(decode(inb.msg.payload))}`);
            resolve();
          } else if (inb.msg.profileId === Profile.Common && inb.msg.messageType === CommonMsg.StatusReport) {
            const st = decodeStatusReport(inb.msg.payload);
            if (st.statusCode === CommonStatus.Success) resolve();
            else reject(new Error(`Detect ${hex(id)} refused ${mode}: profile 0x${st.profileId.toString(16)} code 0x${st.statusCode.toString(16)}`));
          } else reject(new Error(`unexpected reply to ${mode}: profile 0x${inb.msg.profileId.toString(16)} type ${inb.msg.messageType}`));
        },
      );
    });
  }

  describe(s: DetectState): string {
    const o = s.open === undefined ? '?' : s.open ? 'open' : 'closed';
    const battery = s.battery ? `, battery ${s.battery.volts.toFixed(2)} V` : '';
    const low = (s.batteryReplace ?? 1) > 1 ? ' (replace)' : '';
    return `${o}${s.uncalibrated ? ' (uncalibrated)' : ''}${s.motion ? ', motion' : ''}${s.tampered ? ', TAMPERED' : ''}${battery}${low}`;
  }

  /** `initial`: the burst answering our subscription, whose events are history (not live motion). */
  private applyNotification(id: bigint, payload: Uint8Array, initial = false): void {
    let n;
    try {
      n = parseNotification(payload);
    } catch (e) {
      this.log.warn(`undecodable notification from Detect ${hex(id)}: ${(e as Error).message}`);
      return;
    }
    const s = this.stateOf(id);
    const before = this.describe(s);
    (this.verbose() ? this.log.info : this.log.debug).call(
      this.log,
      `Detect ${hex(id)} notification${initial ? ' (initial)' : ''}: ` +
        [...n.dataElements.map((el) => `0x${el.profileId.toString(16)}=${el.data ? fmtTlv(el.data) : '-'}`), ...n.events.map((ev) => `ev${fmtTlv(ev)}`)].join(' '),
    );
    for (const el of n.dataElements) {
      if (!el.data || (el.resourceId !== undefined && el.resourceId !== id)) continue;
      const data = mergeTrait(s.traits.get(el.profileId), el.subPath, el.data);
      s.traits.set(el.profileId, data);
      this.applyTrait(s, el.profileId, data, false);
    }
    let lastProfile: number | undefined;
    for (const ev of n.events) {
      // Events after the first may omit the trait profile when it repeats.
      const p = field(ev, 15);
      const profile = p?.type === 'array' ? asNumber(p.value[0]) : (asNumber(p) ?? lastProfile);
      lastProfile = profile;
      const data = field(ev, 50);
      if (profile === undefined) continue;
      this.log.debug(`Detect ${hex(id)} event on 0x${profile.toString(16)} type ${asNumber(field(ev, 17)) ?? '?'}`);
      if (initial && profile === DetectTrait.AmbientMotion) continue;
      if (profile === DetectTrait.BatteryAlgoLog) {
        this.applyBattery(s, data, asNumber(field(ev, 12)));
        continue;
      }
      this.applyTrait(s, profile, data, true, asNumber(field(ev, 12)));
    }
    const after = this.describe(s);
    if (before !== after) {
      this.log.info(`Detect ${hex(id)}: ${after}`);
      this.emit('state', s);
    }
    if (s.uncalibrated) this.calibrate(id);
  }

  /**
   * Make an uncalibrated Detect relearn its magnet (at most hourly). The open/close test straight from
   * uncalibrated left a factory-reset Detect reading "open" on a closed door; placement guidance, then
   * the test, then idle (as done by hand) calibrated it correctly. Idle at the end, because the Detect
   * can stay in a test mode (its light shows the magnet) afterwards.
   */
  private calibrate(id: bigint): void {
    const last = this.calibratedAt.get(id);
    if (last !== undefined && Date.now() - last < CALIBRATE_RETRY_MS) return;
    this.calibratedAt.set(id, Date.now());
    this.log.info(`Detect ${hex(id)} is uncalibrated (new battery?); calibrating its open/close sensor`);
    const pause = () => new Promise((r) => setTimeout(r, CALIBRATE_STEP_MS));
    void (async () => {
      try {
        await this.setTestMode(id, 'placementGuidance');
        await pause();
        await this.setTestMode(id, 'openCloseTest');
        await pause();
        await this.setTestMode(id, 'idle');
      } catch (e) {
        this.log.warn(`could not calibrate Detect ${hex(id)}: ${(e as Error).message}`);
      }
    })();
  }

  private applyBattery(s: DetectState, data: TlvElement | undefined, atMs = Date.now()): void {
    if (!data) return;
    const raw = asNumber(field(data, 3)) || asNumber(field(data, 1));
    if (!raw) return;
    const volts = raw / 16384;
    if (volts < 1 || volts > 4.5) return;
    if (s.battery && s.battery.atMs > atMs) return; // older history
    const esr = asNumber(field(data, 4));
    s.battery = { volts, ohms: esr ? esr / 4096 : undefined, atMs };
  }

  /**
   * The Guard's record of this Detect's door (it gets the Detect's reports separately), which covers
   * readings the Detect sent while its link to us was down. Older readings than ours are ignored.
   */
  applyGuardOpen(id: bigint, open: boolean, atMs: number): void {
    const s = this.stateOf(id);
    if (s.openAtMs !== undefined && atMs <= s.openAtMs) return;
    s.openAtMs = atMs;
    if (s.open === open) return;
    s.open = open;
    this.log.info(`Detect ${hex(id)}: ${this.describe(s)} (from the Guard)`);
    this.emit('state', s);
  }

  private applyTrait(s: DetectState, profile: number, data: TlvElement | undefined, isEvent: boolean, atMs?: number): void {
    const v = data ? asNumber(field(data, 1)) : undefined;
    switch (profile) {
      case DetectTrait.OpenClose: {
        // 1 closed, 2 open; 3 = uncalibrated (until an openCloseTest). Events read {1: new, 2: old}.
        // Data carries its own timestamp (field 3); an event's is the event's.
        const ts = (data && !isEvent ? asNumber(field(data, 3)) : undefined) ?? atMs ?? Date.now();
        if (s.openAtMs !== undefined && ts < s.openAtMs) break; // the Guard already told us something newer
        if (v === 1 || v === 2) {
          s.open = v === 2;
          s.openAtMs = ts;
        }
        if (v !== undefined) s.uncalibrated = v === 3;
        break;
      }
      case DetectTrait.BatteryPowerSource:
        if (!isEvent) s.batteryReplace = asNumber(field(data!, 32)) ?? s.batteryReplace;
        break;
      case DetectTrait.Tamper:
        if (v === 1) s.tampered = false;
        else if (v === 2) s.tampered = true;
        break;
      case DetectTrait.AmbientMotion:
        if (isEvent) this.motionDetected(s);
        break;
    }
    void asBigInt;
  }

  private motionDetected(s: DetectState): void {
    s.motion = true;
    clearTimeout(this.motionTimers.get(s.nodeId));
    this.motionTimers.set(
      s.nodeId,
      setTimeout(() => {
        s.motion = false;
        this.emit('state', s);
      }, MOTION_HOLD_MS),
    );
  }
}
