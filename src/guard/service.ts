/**
 * The service side of a Nest Guard's WDM conversation.
 *
 *   Guard → SubscribeRequest (its settings traits) on exchange E
 *   us    → Notification part 1 (settings)  ← Guard StatusReport
 *   us    → Notification part 2 (intrusion) ← Guard StatusReport
 *   us    → SubscribeResponse {sub id, timeout}; E done
 *   us    → SubscribeRequest (Guard's live traits, same sub id) on new exchange F
 *   Guard → Notifications on F (we answer each with StatusReport success), then SubscribeResponse
 *   Guard → later Notifications / SubscribeConfirm on new exchanges (StatusReport success)
 *
 * Settings changes are pushed as Notifications on new exchanges with a new data version.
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
import { asBigInt, asNumber, decode, field, tlv, type TlvElement, fmtTlv } from '../weave/tlv';
import { buildSettingsElements, type GuardSettings } from './settings';

/** Traits we subscribe to on the Guard (NSR kGuardLiveTraits). */
export const GUARD_LIVE_TRAITS = [
  0x00000017, 0x00000019, 0x0000001c, 0x235a0201, 0x235a0301, 0x235a0303, 0x235a0305, 0x235a0306, 0x235a0307, 0x235a0801,
  0x235a0c01, 0x235a0c02, 0x235a0c03, 0x235a2104,
];

export const GuardTrait = {
  SecurityAlarming: 0x235a0301,
  SecurityArm: 0x235a0303,
  BlockingIssues: 0x235a0306,
  PanicAlarming: 0x235a0307,
} as const;

export type ArmMode = 'off' | 'home' | 'away';
/** 'arming' = exit countdown running. */
export type ArmState = 'disarmed' | 'arming' | 'armed';
export type AlarmState = 'none' | 'prealarm' | 'alarming';

export interface GuardState {
  online: boolean;
  /** The Guard's last command went unanswered (cleared by its next reply or a new subscription). */
  unresponsive: boolean;
  armMode?: ArmMode;
  armState?: ArmState;
  alarmState?: AlarmState;
  panic?: AlarmState;
  /** When the arm mode last changed (ms since epoch; SecurityArmTrait field 7). */
  armChangedMs?: number;
  blockingIssues: number[];
  /** Latest data per trait profile id. */
  traits: Map<number, TlvElement>;
}

const ARM_MODES: Record<number, ArmMode> = { 1: 'off', 2: 'home', 3: 'away' };
const ALARM_STATES: Record<number, AlarmState> = { 1: 'none', 2: 'prealarm', 3: 'alarming' };

interface Link {
  transport: Transport;
  session: CaseSession;
  localNodeId: bigint;
  version: 1 | 2;
  subscriptionId: bigint;
}

export interface GuardServiceEvents {
  state: [state: GuardState];
  subscribed: [];
  /** A sensor fact the Guard recorded (SecurityAlarmingTrait event 3), e.g. a Detect's door opening. */
  fact: [fact: GuardFact];
}

/** Fact types: 1 door open, 3 door closed, 4 window open, 6 window closed, 7 Detect motion, 16/17 tamper/clear. */
export interface GuardFact {
  type: number;
  nodeId: bigint;
  /** When the sensor saw it (ms since epoch). */
  atMs: number;
}

export class GuardService extends EventEmitter<GuardServiceEvents> {
  readonly state: GuardState = { online: false, unresponsive: false, blockingIssues: [], traits: new Map() };
  private link?: Link;
  private dataVersion = BigInt(Date.now());

  constructor(
    private readonly node: WeaveNode,
    readonly guardNodeId: bigint,
    private readonly settings: () => GuardSettings | undefined,
    /** WDM from other nodes (Detects behind the Guard). */
    private readonly otherPeer?: (inb: Inbound) => void,
    /** True to log raw Guard notifications and command replies at info level (diagnostics). */
    private readonly verbose: () => boolean = () => false,
  ) {
    super();
    node.handle(PROFILE_WDM, (inb) => this.onUnsolicited(inb));
  }

  private get log() {
    return this.node.log;
  }

  // -------------------------------------------------------------------------
  // Guard subscribes to our settings
  // -------------------------------------------------------------------------

  private onUnsolicited(inb: Inbound): void {
    if (inb.peerNodeId !== this.guardNodeId) {
      if (this.otherPeer) return this.otherPeer(inb);
      this.log.info(`WDM message from unknown node ${hex(inb.peerNodeId)} ignored`);
      return;
    }
    switch (inb.msg.messageType) {
      case WdmMsg.SubscribeRequest:
        return this.onSubscribeRequest(inb);
      case WdmMsg.NotificationRequest:
        this.applyNotification(inb.msg.payload);
        return inb.status(Profile.Common, CommonStatus.Success);
      case WdmMsg.SubscribeConfirmRequest:
        return inb.status(Profile.Common, CommonStatus.Success);
      case WdmMsg.SubscribeCancelRequest:
        this.log.info('Guard cancelled its subscription');
        return inb.status(Profile.Common, CommonStatus.Success);
      default:
        this.log.info(`WDM message type 0x${inb.msg.messageType.toString(16)} from Guard not handled`);
    }
  }

  private onSubscribeRequest(inb: Inbound): void {
    if (!inb.session) return;
    const req = parseSubscribeRequest(inb.msg.payload);
    const timeout = Math.max(req.timeoutMin ?? 0, Math.min(120, req.timeoutMax ?? 120));
    const subscriptionId = req.subscriptionId ?? BigInt(randomInt(0x1000, 0x7fffffff));
    this.link = {
      transport: inb.transport,
      session: inb.session,
      localNodeId: inb.localNodeId,
      version: inb.msg.version,
      subscriptionId,
    };
    this.setUnresponsive(false);
    this.log.info(`Guard subscribed to ${req.paths.length} settings traits (sub 0x${subscriptionId.toString(16)}, timeout ${timeout}s)`);

    const cfg = this.settings();
    if (!cfg) {
      this.log.warn('no Guard settings configured; answering the subscription without data');
      inb.reply(PROFILE_WDM, WdmMsg.SubscribeResponse, encodeSubscribeResponse(subscriptionId, timeout));
      this.subscribeToGuard();
      return;
    }
    const ver = this.nextDataVersion();
    const peer = inb.peerNodeId;
    const ex = inb.msg.exchangeId;
    let part = 1;
    inb.reply(PROFILE_WDM, WdmMsg.NotificationRequest, encodeNotification(subscriptionId, buildSettingsElements(cfg, this.guardNodeId, ver, 1)));
    this.node.onExchange(peer, ex, false, (next) => {
      if (!this.isSuccess(next, `settings part ${part}`)) {
        this.node.endExchange(peer, ex, false);
        return;
      }
      if (part === 1) {
        part = 2;
        next.reply(PROFILE_WDM, WdmMsg.NotificationRequest, encodeNotification(subscriptionId, buildSettingsElements(cfg, this.guardNodeId, ver, 2)));
        return;
      }
      this.node.endExchange(peer, ex, false);
      next.reply(PROFILE_WDM, WdmMsg.SubscribeResponse, encodeSubscribeResponse(subscriptionId, timeout));
      this.log.info(`settings delivered to Guard (data version ${ver})`);
      this.subscribeToGuard();
    });
  }

  private isSuccess(inb: Inbound, what: string): boolean {
    if (inb.msg.profileId === Profile.Common && inb.msg.messageType === CommonMsg.StatusReport) {
      const s = decodeStatusReport(inb.msg.payload);
      if (s.statusCode === CommonStatus.Success) return true;
      this.log.warn(`Guard rejected ${what}: profile 0x${s.profileId.toString(16)} code 0x${s.statusCode.toString(16)}`);
      return false;
    }
    this.log.warn(`unexpected reply to ${what}: profile 0x${inb.msg.profileId.toString(16)} type ${inb.msg.messageType}`);
    return false;
  }

  // -------------------------------------------------------------------------
  // We subscribe to the Guard's live state
  // -------------------------------------------------------------------------

  private subscribeToGuard(): void {
    const link = this.link;
    if (!link) return;
    let initial = 0;
    // The initial burst replays recent facts; hand on only each sensor's latest, once subscribed.
    const history = new Map<bigint, GuardFact>();
    this.node.startExchange(
      {
        transport: link.transport,
        peerNodeId: this.guardNodeId,
        localNodeId: link.localNodeId,
        session: link.session,
        version: link.version,
        profileId: PROFILE_WDM,
        messageType: WdmMsg.SubscribeRequest,
        payload: encodeSubscribeRequest(link.subscriptionId, GUARD_LIVE_TRAITS),
      },
      (inb) => {
        if (inb.msg.profileId === PROFILE_WDM && inb.msg.messageType === WdmMsg.NotificationRequest) {
          initial++;
          this.applyNotification(inb.msg.payload, history);
          inb.status(Profile.Common, CommonStatus.Success);
        } else if (inb.msg.profileId === PROFILE_WDM && inb.msg.messageType === WdmMsg.SubscribeResponse) {
          const r = parseSubscribeResponse(inb.msg.payload);
          this.node.endExchange(this.guardNodeId, inb.msg.exchangeId, true);
          this.state.online = true;
          this.log.info(`subscribed to Guard state (${initial} initial notifications${r.timeout ? `, timeout ${r.timeout}s` : ""})`);
          this.emit('subscribed');
          this.emit('state', this.state);
          for (const f of history.values()) this.emit('fact', f);
        } else if (inb.msg.profileId === Profile.Common && inb.msg.messageType === CommonMsg.StatusReport) {
          const s = decodeStatusReport(inb.msg.payload);
          this.log.warn(`Guard refused our subscription: profile 0x${s.profileId.toString(16)} code 0x${s.statusCode.toString(16)}`);
          this.node.endExchange(this.guardNodeId, inb.msg.exchangeId, true);
        }
      },
    );
  }

  /** `history`: collect open/close facts there (latest per sensor) instead of emitting them. */
  private applyNotification(payload: Uint8Array, history?: Map<bigint, GuardFact>): void {
    let n;
    try {
      n = parseNotification(payload);
    } catch (e) {
      this.log.warn(`undecodable notification from Guard: ${(e as Error).message}`);
      return;
    }
    (this.verbose() ? this.log.info : this.log.debug).call(
      this.log,
      `Guard notification: ` +
        [...n.dataElements.map((el) => `0x${el.profileId.toString(16)}${el.resourceId !== undefined && el.resourceId !== this.guardNodeId ? '@' + el.resourceId.toString(16) : ''}${el.subPath.length ? '/' + el.subPath.map(String).join('/') : ''}=${el.data ? fmtTlv(el.data) : '-'}`), ...n.events.map((ev) => `ev${fmtTlv(ev)}`)].join(' '),
    );
    let lastProfile: number | undefined;
    for (const ev of n.events) {
      // Events after the first may omit the trait profile when it repeats.
      const p = field(ev, 15);
      const profile = p?.type === 'array' ? asNumber(p.value[0]) : (asNumber(p) ?? lastProfile);
      lastProfile = profile;
      if (profile !== GuardTrait.SecurityAlarming || asNumber(field(ev, 17)) !== 3) continue;
      const data = field(ev, 50);
      const fact = data && field(data, 1);
      const type = fact && asNumber(field(fact, 1));
      const nodeId = fact && asBigInt(field(fact, 2));
      const at = fact && asBigInt(field(fact, 3));
      if (type === undefined || nodeId === undefined) continue;
      const f: GuardFact = { type, nodeId, atMs: at !== undefined ? Number(at) : Date.now() };
      if (!history) this.emit('fact', f);
      else if (type >= 1 && type <= 6 && f.atMs >= (history.get(nodeId)?.atMs ?? 0)) history.set(nodeId, f);
    }
    let changed = false;
    for (const el of n.dataElements) {
      if (!el.data || (el.resourceId !== undefined && el.resourceId !== this.guardNodeId)) continue;
      this.state.traits.set(el.profileId, mergeTrait(this.state.traits.get(el.profileId), el.subPath, el.data));
      changed = true;
    }
    if (!changed) return;
    const snapshot = () =>
      JSON.stringify([this.state.armMode, this.state.armState, this.state.alarmState, this.state.panic, this.state.blockingIssues]);
    const before = snapshot();
    this.decode();
    const after = snapshot();
    if (before !== after) {
      this.log.info(
        `Guard state: mode=${this.state.armMode} arm=${this.state.armState} alarm=${this.state.alarmState} panic=${this.state.panic}` +

          (this.state.blockingIssues.length ? ` blocking=[${this.state.blockingIssues.join(',')}]` : ''),
      );
      this.emit('state', this.state);
    }
  }

  private decode(): void {
    const t = this.state.traits;
    const arm = t.get(GuardTrait.SecurityArm);
    if (arm) {
      // Field 1 = arm mode. Field 3 is a transition flag, not an arm state: 2 while the exit countdown
      // runs, 1 once settled (observed on a real Guard: Away + 3=2 for 60 s, then 3=1). Field 7 = when it changed.
      this.state.armMode = ARM_MODES[asNumber(field(arm, 1)) ?? 0];
      const transition = asNumber(field(arm, 3));
      this.state.armState = this.state.armMode === 'off' || !this.state.armMode ? 'disarmed' : transition === 2 ? 'arming' : 'armed';
      const t7 = asBigInt(field(arm, 7));
      this.state.armChangedMs = t7 !== undefined ? Number(t7) : undefined;
    }
    const alarm = t.get(GuardTrait.SecurityAlarming);
    if (alarm) this.state.alarmState = ALARM_STATES[asNumber(field(alarm, 1)) ?? 0];
    const panic = t.get(GuardTrait.PanicAlarming);
    if (panic) this.state.panic = ALARM_STATES[asNumber(field(panic, 1)) ?? 0];
    const blocking = t.get(GuardTrait.BlockingIssues);
    if (blocking) {
      const list = field(blocking, 1);
      this.state.blockingIssues =
        list && (list.type === 'array' || list.type === 'struct')
          ? list.value.map((e) => asNumber(field(e, 1))).filter((c): c is number => c !== undefined)
          : [];
    }
  }

  // -------------------------------------------------------------------------
  // Commands
  // -------------------------------------------------------------------------

  /**
   * Arm or disarm (SecurityArmTrait 0x235a0303 schema v5, command 1), as `userId` via the "remote app"
   * method (4). Resolves when the Guard accepts; rejects on refusal or timeout.
   */
  /** Entries of one list in the Guard's issue trait (0x235a0306: 1 = blocking, 2 = open sensors, 3 = ?). */
  issues(list: 1 | 2 | 3): TlvElement[] {
    const t = this.state.traits.get(GuardTrait.BlockingIssues);
    const l = t && field(t, list);
    return l && (l.type === 'array' || l.type === 'struct') ? l.value : [];
  }

  /**
   * `extra`: further command arguments after {1: mode, 2: actor}. Argument 3 = an array of issue entries
   * (as in list 2 of the issue trait) arms despite those open sensors ("arm anyway").
   */
  setArmMode(mode: ArmMode, userId: bigint, timeoutMs = 10000, extra: TlvElement[] = []): Promise<void> {
    const link = this.link;
    if (!link) return Promise.reject(new Error('Guard is not connected'));
    const wire = { off: 1, home: 2, away: 3 }[mode];
    const user = Buffer.alloc(10);
    user.writeUInt16LE(2, 0); // RESOURCE_TYPE_USER
    user.writeBigUInt64LE(userId, 2);
    const payload = encodeCustomCommand(this.guardNodeId, GuardTrait.SecurityArm, 5, 1, [
      tlv.uint(1, wire),
      tlv.struct(2, [tlv.uint(1, 4), tlv.bytes(2, user)]),
      ...extra,
    ]);
    return new Promise((resolve, reject) => {
      let exchangeId = 0;
      const timer = setTimeout(() => {
        this.node.endExchange(this.guardNodeId, exchangeId, true);
        this.setUnresponsive(true);
        reject(new Error('Guard did not answer the arm command'));
      }, timeoutMs);
      exchangeId = this.node.startExchange(
        {
          transport: link.transport,
          peerNodeId: this.guardNodeId,
          localNodeId: link.localNodeId,
          session: link.session,
          version: link.version,
          profileId: PROFILE_WDM,
          messageType: WdmMsg.CustomCommandRequest,
          payload,
        },
        (inb) => {
          clearTimeout(timer);
          this.setUnresponsive(false);
          this.node.endExchange(this.guardNodeId, inb.msg.exchangeId, true);
          if (inb.msg.profileId === PROFILE_WDM && inb.msg.messageType === WdmMsg.CustomCommandResponse) {
            // The reply carries a result {2: {1: code}}: 1 armed; 3 not armed (seen with an open door and
            // no bypass list). The Guard answers this way even when it refuses.
            let result: number | undefined;
            try {
              const reply = inb.msg.payload.length ? decode(inb.msg.payload) : undefined;
              if (this.verbose()) this.log.info(`arm reply: ${reply ? fmtTlv(reply) : '(empty)'}`);
              const r2 = reply && field(reply, 2);
              result = r2 && asNumber(field(r2, 1));
            } catch {
              /* no readable result */
            }
            if (mode !== 'off' && result !== undefined && result !== 1) {
              reject(new Error(`Guard did not arm "${mode}" (result ${result})`));
              return;
            }
            this.log.info(`Guard accepted arm mode "${mode}"`);
            resolve();
          } else if (inb.msg.profileId === Profile.Common && inb.msg.messageType === CommonMsg.StatusReport) {
            const st = decodeStatusReport(inb.msg.payload);
            if (st.statusCode === CommonStatus.Success) resolve();
            else reject(new Error(`Guard refused arm mode "${mode}": profile 0x${st.profileId.toString(16)} code 0x${st.statusCode.toString(16)}`));
          } else {
            reject(new Error(`unexpected reply to arm command: profile 0x${inb.msg.profileId.toString(16)} type ${inb.msg.messageType}`));
          }
        },
      );
    });
  }

  private setUnresponsive(v: boolean): void {
    if (this.state.unresponsive === v) return;
    this.state.unresponsive = v;
    if (v) this.log.warn('the Guard is not answering commands; Home shows a fault until it does');
    else this.log.info('the Guard is answering commands again');
    this.emit('state', this.state);
  }

  // -------------------------------------------------------------------------
  // Settings updates
  // -------------------------------------------------------------------------

  private nextDataVersion(): bigint {
    this.dataVersion += 1n;
    return this.dataVersion;
  }

  /** Push current settings to a subscribed Guard (e.g. after a PIN change). */
  pushSettings(): void {
    const link = this.link;
    const cfg = this.settings();
    if (!link || !cfg) return;
    const ver = this.nextDataVersion();
    const send = (part: 1 | 2) =>
      this.node.startExchange(
        {
          transport: link.transport,
          peerNodeId: this.guardNodeId,
          localNodeId: link.localNodeId,
          session: link.session,
          version: link.version,
          profileId: PROFILE_WDM,
          messageType: WdmMsg.NotificationRequest,
          payload: encodeNotification(link.subscriptionId, buildSettingsElements(cfg, this.guardNodeId, ver, part)),
        },
        (inb) => {
          this.node.endExchange(this.guardNodeId, inb.msg.exchangeId, true);
          if (this.isSuccess(inb, `settings update part ${part}`) && part === 1) send(2);
          else if (part === 2) this.log.info(`settings update delivered (data version ${ver})`);
        },
      );
    send(1);
  }
}

export { asBigInt };
