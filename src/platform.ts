import { existsSync, readFileSync, unlinkSync, watchFile } from 'node:fs';
import { join } from 'node:path';
import type { API, Characteristic, DynamicPlatformPlugin, Logging, PlatformAccessory, PlatformConfig, Service } from 'homebridge';
import { loadEndpointCredentials, type EndpointCredentials } from './weave/cert';
import { ServiceEndpoint } from './weave/constants';
import { WeaveServer } from './weave/server';
import { GuardService, type ArmMode, type GuardState } from './guard/service';
import { LatestWins } from './guard/latest-wins';
import { KeyStore } from './guard/keystore';
import { fetchFabricSecret } from './guard/fabric';
import type { GuardDetect, GuardSettings } from './guard/settings';
import { asBigInt, asNumber, field, fmtTlv, tlv, type TlvElement } from './weave/tlv';
import { DetectHub, DetectTestMode, type DetectState } from './detect/service';
import type { DetectSettings, Placement } from './detect/settings';

export const PLUGIN_NAME = 'homebridge-nest-secure-local';
export const PLATFORM_NAME = 'NestSecure';

/** Endpoint certificate files in the identity directory (NSR create_owner_pki_v2.py layout). */
const ENDPOINT_FILES: Record<string, bigint> = {
  directory: ServiceEndpoint.Directory,
  tunnel: ServiceEndpoint.Tunnel,
  router: ServiceEndpoint.Router,
  pairing: ServiceEndpoint.Pairing,
  wdm: ServiceEndpoint.Wdm,
  timesync: ServiceEndpoint.TimeSync,
};

interface NestSecureConfig extends PlatformConfig {
  /** Directory with <role>.weave / <role>.key.weave and access-token.cert / access-token.key.weave. */
  identityDir: string;
  /** This host's LAN address, as written into the Guard's service config. */
  advertiseHost: string;
  /** 16-hex Guard node id. */
  guardNodeId: string;
  directoryPort?: number;
  gatewayPort?: number;
  pairingPort?: number;
  users?: { name: string; pin: string; enabled?: boolean }[];
  timezone?: string;
  exitAllowanceSec?: number;
  entryAllowanceSec?: number;
  /** Paired Detects (any that connect are shown; this names and places them). */
  detects?: { nodeId: string; name?: string; placement?: Placement; room?: string; motion?: boolean; chime?: boolean; home?: boolean; away?: boolean; armWhenOpen?: boolean }[];
}

export class NestSecurePlatform implements DynamicPlatformPlugin {
  private readonly accessories = new Map<string, PlatformAccessory>();
  private server?: WeaveServer;
  private guard?: GuardService;
  private detectHub?: DetectHub;
  private readonly detectServices = new Map<bigint, DetectServices>();
  private keystore?: KeyStore;
  private fetchingSecret = false;

  constructor(
    private readonly log: Logging,
    private readonly config: NestSecureConfig,
    private readonly api: API,
  ) {
    this.api.on('didFinishLaunching', () => {
      this.start().catch((e) => this.log.error(`Nest Secure failed to start: ${(e as Error).stack ?? e}`));
    });
    this.api.on('shutdown', () => this.server?.close());
  }

  configureAccessory(accessory: PlatformAccessory): void {
    this.accessories.set(accessory.UUID, accessory);
  }

  private async start(): Promise<void> {
    const c = this.config;
    if (!c.identityDir || !c.advertiseHost || !c.guardNodeId) {
      this.log.error('Configure identityDir, advertiseHost and guardNodeId (see config.schema.json).');
      return;
    }
    const guardNodeId = BigInt('0x' + c.guardNodeId);
    const creds = new Map<bigint, EndpointCredentials>();
    for (const [role, id] of Object.entries(ENDPOINT_FILES)) {
      const cert = join(c.identityDir, `${role}.weave`);
      const key = join(c.identityDir, `${role}.key.weave`);
      if (existsSync(cert) && existsSync(key)) creds.set(id, loadEndpointCredentials(readFileSync(cert), readFileSync(key)));
    }
    const accessToken = loadEndpointCredentials(
      readFileSync(join(c.identityDir, 'access-token.cert')),
      readFileSync(join(c.identityDir, 'access-token.key.weave')),
    );
    this.keystore = new KeyStore(join(this.api.user.storagePath(), 'nest-secure', `${c.guardNodeId.toLowerCase()}.keys.json`));

    const host = c.advertiseHost;
    // Enrolled by our CLI: everything on one port. (NSR-enrolled Guards use directory 11096, pairing 11097.)
    const gatewayPort = c.gatewayPort ?? 11095;
    const directoryPort = c.directoryPort ?? gatewayPort;
    this.server = new WeaveServer({
      credentialsFor: (id) => creds.get(id),
      directoryEntries: () => [
        { endpointId: ServiceEndpoint.Tunnel, host, port: gatewayPort },
        { endpointId: ServiceEndpoint.Router, host, port: gatewayPort },
        { endpointId: ServiceEndpoint.Pairing, host, port: c.pairingPort ?? gatewayPort },
        { endpointId: ServiceEndpoint.Wdm, host, port: gatewayPort },
        { endpointId: ServiceEndpoint.TimeSync, host, port: gatewayPort },
      ],
      allowedPeers: new Set([guardNodeId]),
      // Detects reach us through the Guard's tunnel: only devices joined to the Guard's fabric get there.
      acceptTunneledPeer: (peer) => {
        this.log.info(`accepting CASE from ${peer.toString(16).padStart(16, '0')} through the Guard's tunnel`);
        return true;
      },
      log: { info: (m) => this.log.info(m), warn: (m) => this.log.warn(m), debug: (m) => this.log.debug(m) },
      // Read the fabric secret (needed for PINs) when the Guard opens its tunnel, unless we already have
      // it for this fabric (a factory reset + re-enrollment creates a new fabric).
      onTunnelOpen: ({ peerNodeId, fabricId, remoteAddress }) => {
        if (peerNodeId === guardNodeId && remoteAddress) void this.ensureFabricSecret(remoteAddress, guardNodeId, accessToken, fabricId);
      },
    });
    this.detectHub = new DetectHub(this.server.node, () => this.keystore?.keys(), (id) => this.detectSettings(id), () =>
      // Diagnostics: while <storage>/nest-secure/debug exists, raw Detect reports are logged at info level.
      this.debugEnabled(),
    );
    this.detectHub.on('state', (s) => this.updateDetect(s));
    this.watchTestModeTrigger();
    this.watchArmTrigger();
    this.guard = new GuardService(
      this.server.node,
      guardNodeId,
      () => this.settings(),
      (inb) => this.detectHub?.onUnsolicited(inb),
      () => this.debugEnabled(),
    );
    this.guard.on('state', (s) => this.updateAccessory(s));
    this.guard.on('fact', (f) => {
      if (!this.knownDetects().includes(f.nodeId)) return;
      // Door/window open (1, 2, 4, 5) or closed (3, 6), as NSR reads them.
      if ([1, 2, 4, 5].includes(f.type)) this.detectHub?.applyGuardOpen(f.nodeId, true, f.atMs);
      else if ([3, 6].includes(f.type)) this.detectHub?.applyGuardOpen(f.nodeId, false, f.atMs);
    });

    await this.server.listenTcp(directoryPort);
    if (gatewayPort !== directoryPort) await this.server.listenTcp(gatewayPort);
    this.log.info(`Weave service for Guard ${c.guardNodeId} on TCP :${directoryPort}/:${gatewayPort}, advertising ${host}`);
    this.setupAccessory();
    for (const d of c.detects ?? []) this.setupDetect(BigInt('0x' + d.nodeId));
  }

  private async ensureFabricSecret(host: string, guard: bigint, accessToken: EndpointCredentials, fabricId?: bigint): Promise<void> {
    if (!this.keystore || this.keystore.hasFabricSecret(fabricId) || this.fetchingSecret) return;
    this.fetchingSecret = true;
    try {
      // Right after enrollment the Guard answers Busy (Common 0x40) for a while; keep trying.
      for (let attempt = 1; ; attempt++) {
        try {
          this.keystore.setFabricSecret(await fetchFabricSecret(host, guard, accessToken), fabricId);
          break;
        } catch (e) {
          if (attempt >= 8) throw e;
          this.log.debug(`fabric secret not available yet (${(e as Error).message}); retrying in 15 s`);
          await new Promise((r) => setTimeout(r, 15000));
        }
      }
      this.log.info('Read the fabric secret from the Guard; pushing keypad passcodes');
      this.guard?.pushSettings();
    } catch (e) {
      this.log.warn(`Could not read the fabric secret from the Guard at ${host}: ${(e as Error).message}`);
    } finally {
      this.fetchingSecret = false;
    }
  }

  private detectConfig(id: bigint) {
    return (this.config.detects ?? []).find((d) => BigInt('0x' + d.nodeId) === id);
  }

  private detectSettings(id: bigint, quiet = false): DetectSettings {
    const d = this.detectConfig(id);
    if (!d && !quiet) this.log.info(`Detect ${id.toString(16).padStart(16, '0')} is not in the "detects" config; using defaults (door)`);
    return {
      name: d?.name ?? `Detect ${id.toString(16).slice(-4)}`,
      placement: d?.placement ?? 'door',
      room: d?.room ?? 'Entryway',
      motionEnabled: d?.motion !== false,
      quietOpenEnabled: true,
      pathlightBrightness: 2,
      petRejection: false,
      chime: d?.chime === false ? 0 : 1,
      homeEnabled: d?.home !== false,
      awayEnabled: d?.away !== false,
    };
  }

  /** Detects the Guard should know: configured, paired earlier (cached accessories), or seen now. */
  private knownDetects(): bigint[] {
    const ids = new Set<bigint>();
    for (const d of this.config.detects ?? []) ids.add(BigInt('0x' + d.nodeId));
    for (const a of this.accessories.values()) if (typeof a.context.detectNodeId === 'string') ids.add(BigInt('0x' + a.context.detectNodeId));
    for (const id of this.detectHub?.detects.keys() ?? []) ids.add(id);
    return [...ids];
  }

  private guardDetects(): GuardDetect[] {
    return this.knownDetects().map((id) => {
      const ident = this.detectHub?.detects.get(id)?.traits.get(0x17);
      const sw = ident ? field(ident, 7) : undefined;
      return {
        nodeId: id,
        settings: this.detectSettings(id, true),
        productId: ident ? asNumber(field(ident, 3)) : undefined,
        softwareVersion: sw?.type === 'utf8' ? sw.value : undefined,
      };
    });
  }

  private settings(): GuardSettings | undefined {
    const keys = this.keystore?.keys();
    if (!keys || !this.keystore) return undefined;
    const c = this.config;
    const ks = this.keystore;
    return {
      users: (c.users ?? []).map((u, i) => ({ key: i + 1, userId: ks.userId(u.name), pin: String(u.pin), enabled: u.enabled !== false })),
      timezone: c.timezone ?? Intl.DateTimeFormat().resolvedOptions().timeZone ?? 'UTC',
      utcOffsetMinutes: -new Date().getTimezoneOffset(),
      exitAllowanceSec: c.exitAllowanceSec ?? 60,
      prealarmAwaySec: c.entryAllowanceSec ?? 30,
      prealarmHomeSec: c.entryAllowanceSec ?? 30,
      armingRequiresAuth: false,
      motionDetectionEnabled: true,
      homeMotionEnabled: false,
      awayMotionEnabled: true,
      homeGlassBreakEnabled: false,
      awayGlassBreakEnabled: true,
      microphoneEnabled: true,
      bypassFeatureEnabled: true,
      appConfigComplete: true,
      deviceReady: true,
      detects: this.guardDetects(),
      keys,
    };
  }

  // ---------------------------------------------------------------------------
  // HomeKit
  // ---------------------------------------------------------------------------

  private securityService?: Service;

  /** HomeKit arm requests, one in flight at a time; a burst collapses to its latest request. */
  private readonly armQueue = new LatestWins<ArmMode>(
    async (mode) => {
      const actor = this.config.users?.[0]?.name;
      if (!this.guard || !this.keystore || !actor) throw new Error('Guard is not ready');
      // Like the Nest app's "arm anyway", for Detects configured with armWhenOpen: the Guard skips each
      // one listed in argument 3 until it closes. Any other open sensor makes the Guard refuse.
      const open = mode !== 'off' ? this.guard.issues(2) : [];
      const nameOf = (e: TlvElement) => {
        const id = asBigInt(field(e, 2));
        return id !== undefined ? this.detectSettings(id, true).name : 'an unknown sensor';
      };
      const bypass = open.filter((e) => {
        const id = asBigInt(field(e, 2));
        return id !== undefined && !!this.config.detects?.find((d) => BigInt('0x' + d.nodeId) === id)?.armWhenOpen;
      });
      const blocking = open.filter((e) => !bypass.includes(e));
      if (blocking.length) {
        const names = blocking.map(nameOf).join(', ');
        this.log.warn(`can't arm "${mode}": open: ${names}`);
        throw new Error(`open: ${names}`);
      }
      if (bypass.length) this.log.info(`arming "${mode}" with ${bypass.map(nameOf).join(', ')} open; protected again once closed`);
      await this.guard.setArmMode(mode, this.keystore.userId(actor), 10000, bypass.length ? [tlv.array(3, bypass)] : []);
    },
    (mode) => {
      const s = this.guard?.state;
      const already = !!s && s.armMode === mode && s.alarmState === 'none' && s.panic === 'none';
      if (already) this.log.info(`Guard is already in arm mode "${mode}"; not sending it again`);
      return already;
    },
    (dropped, by) => this.log.info(`arm mode "${dropped}" replaced by "${by}" before it was sent`),
  );

  private setupAccessory(): void {
    const { hap } = this.api;
    const uuid = hap.uuid.generate(`nest-secure-guard-${this.config.guardNodeId.toLowerCase()}`);
    let accessory = this.accessories.get(uuid);
    if (!accessory) {
      accessory = new this.api.platformAccessory(this.config.name ?? 'Nest Guard', uuid);
      this.api.registerPlatformAccessories(PLUGIN_NAME, PLATFORM_NAME, [accessory]);
      this.accessories.set(uuid, accessory);
    }
    accessory
      .getService(hap.Service.AccessoryInformation)!
      .setCharacteristic(hap.Characteristic.Manufacturer, 'Nest')
      .setCharacteristic(hap.Characteristic.Model, 'Nest Guard')
      .setCharacteristic(hap.Characteristic.SerialNumber, this.config.guardNodeId.toLowerCase());

    const svc = accessory.getService(hap.Service.SecuritySystem) ?? accessory.addService(hap.Service.SecuritySystem);
    const Target = hap.Characteristic.SecuritySystemTargetState;
    svc.getCharacteristic(Target).setProps({ validValues: [Target.STAY_ARM, Target.AWAY_ARM, Target.DISARM] });
    svc.getCharacteristic(Target).onSet(async (value, _context, connection) => {
      const mode = value === Target.AWAY_ARM ? 'away' : value === Target.STAY_ARM ? 'home' : 'off';
      const from = connection ? `${connection.remoteAddress.replace(/^::ffff:/, '')}${connection.username ? ` (${connection.username})` : ''}` : 'unknown';
      this.log.info(`HomeKit asks for arm mode "${mode}" from ${from}`);
      if (!this.guard || !this.keystore || !this.config.users?.[0]?.name) {
        this.log.warn('Cannot arm/disarm from HomeKit: configure at least one keypad user');
        throw new this.api.hap.HapStatusError(this.api.hap.HAPStatus.SERVICE_COMMUNICATION_FAILURE);
      }
      try {
        await this.armQueue.submit(mode);
      } catch (e) {
        this.log.warn((e as Error).message);
        setTimeout(() => this.guard && this.updateAccessory(this.guard.state), 500);
        throw new this.api.hap.HapStatusError(this.api.hap.HAPStatus.SERVICE_COMMUNICATION_FAILURE);
      }
    });
    this.securityService = svc;
    svc.getCharacteristic(hap.Characteristic.StatusFault).updateValue(hap.Characteristic.StatusFault.GENERAL_FAULT);
  }

  private updateAccessory(s: GuardState): void {
    const svc = this.securityService;
    if (!svc) return;
    const { Characteristic: C } = this.api.hap;
    const Current = C.SecuritySystemCurrentState;
    const Target = C.SecuritySystemTargetState;

    const target = s.armMode === 'away' ? Target.AWAY_ARM : s.armMode === 'home' ? Target.STAY_ARM : Target.DISARM;
    let current: number;
    if (s.alarmState === 'alarming' || s.panic === 'alarming') current = Current.ALARM_TRIGGERED;
    else if (s.armState === 'armed') current = s.armMode === 'away' ? Current.AWAY_ARM : Current.STAY_ARM;
    // Disarmed, or exit countdown running: target ≠ current while arming.
    else current = Current.DISARMED;

    svc.getCharacteristic(Target).updateValue(target);
    svc.getCharacteristic(Current).updateValue(current);
    svc.getCharacteristic(C.StatusFault).updateValue(s.online && !s.unresponsive && s.blockingIssues.length === 0 ? C.StatusFault.NO_FAULT : C.StatusFault.GENERAL_FAULT);
    (svc.getCharacteristic(C.StatusTampered) as Characteristic).updateValue(C.StatusTampered.NOT_TAMPERED);
  }

  private setupDetect(id: bigint): DetectServices {
    const existing = this.detectServices.get(id);
    if (existing) return existing;
    const { hap } = this.api;
    const hexId = id.toString(16).padStart(16, '0');
    const name = this.detectSettings(id).name;
    const uuid = hap.uuid.generate(`nest-secure-detect-${hexId}`);
    let accessory = this.accessories.get(uuid);
    if (!accessory) {
      accessory = new this.api.platformAccessory(name, uuid);
      this.api.registerPlatformAccessories(PLUGIN_NAME, PLATFORM_NAME, [accessory]);
      this.accessories.set(uuid, accessory);
    }
    if (accessory.context.detectNodeId !== hexId) {
      // Newly paired (or from before we recorded ids): the Guard needs it in its settings.
      accessory.context.detectNodeId = hexId;
      this.api.updatePlatformAccessories([accessory]);
      setImmediate(() => this.guard?.pushSettings());
    }
    accessory
      .getService(hap.Service.AccessoryInformation)!
      .setCharacteristic(hap.Characteristic.Manufacturer, 'Nest')
      .setCharacteristic(hap.Characteristic.Model, 'Nest Detect')
      .setCharacteristic(hap.Characteristic.SerialNumber, hexId);
    const contact = accessory.getService(hap.Service.ContactSensor) ?? accessory.addService(hap.Service.ContactSensor, name);
    const motion = accessory.getService(hap.Service.MotionSensor) ?? accessory.addService(hap.Service.MotionSensor, `${name} Motion`);
    const battery = accessory.getService(hap.Service.Battery) ?? accessory.addService(hap.Service.Battery, `${name} Battery`);
    battery.getCharacteristic(hap.Characteristic.ChargingState).updateValue(hap.Characteristic.ChargingState.NOT_CHARGEABLE);
    const svcs = { accessory, contact, motion, battery };
    this.detectServices.set(id, svcs);
    // Battery samples arrive hourly; show the last one we saw until then.
    const saved = accessory.context.battery as { volts: number } | undefined;
    if (saved) this.updateBattery(svcs, saved.volts, false);
    return svcs;
  }

  /**
   * Manual trigger: writing a test mode name (openCloseTest, pirTest, placementGuidance, idle) to
   * <storage>/nest-secure/detect-test-mode sends it to every connected Detect (or, with a node id
   * after the mode, to that one).
   */
  /** Diagnostics: while <storage>/nest-secure/debug exists, raw Guard and Detect messages are logged at info level. */
  private debugEnabled(): boolean {
    return existsSync(join(this.api.user.storagePath(), 'nest-secure', 'debug'));
  }

  /**
   * Diagnostics: "<off|home|away> [tag=value …]" in <storage>/nest-secure/guard-arm sends an arm command
   * as the first keypad user, with extra arguments: a number, true/false, or issues1/issues2/issues3
   * (that list of the Guard's issue trait, copied).
   */
  private watchArmTrigger(): void {
    const file = join(this.api.user.storagePath(), 'nest-secure', 'guard-arm');
    watchFile(file, { interval: 2000 }, () => {
      if (!existsSync(file)) return;
      const [mode, ...args] = readFileSync(file, 'utf8').trim().split(/\s+/);
      try {
        unlinkSync(file);
      } catch {
        /* already gone */
      }
      const actor = this.config.users?.[0]?.name;
      if (!this.guard || !this.keystore || !actor || !['off', 'home', 'away'].includes(mode)) return this.log.warn(`guard-arm: cannot send "${mode}"`);
      const extra: TlvElement[] = [];
      for (const a of args) {
        const [t, v] = a.split('=');
        const tag = Number(t);
        const m = /^issues([123])$/.exec(v ?? '');
        if (m) extra.push(tlv.array(tag, this.guard.issues(Number(m[1]) as 1 | 2 | 3)));
        else if (v === 'true' || v === 'false') extra.push(tlv.bool(tag, v === 'true'));
        else extra.push(tlv.uint(tag, Number(v)));
      }
      this.log.info(`guard-arm: "${mode}" with ${extra.length ? extra.map((e) => fmtTlv(e)).join(' ') : 'no extra arguments'}`);
      this.guard
        .setArmMode(mode as ArmMode, this.keystore.userId(actor), 10000, extra)
        .catch((e: Error) => this.log.warn(`guard-arm: ${e.message}`));
    });
  }

  private watchTestModeTrigger(): void {
    const file = join(this.api.user.storagePath(), 'nest-secure', 'detect-test-mode');
    watchFile(file, { interval: 2000 }, () => {
      if (!existsSync(file)) return;
      // "<mode>" for every connected Detect, or "<mode> <node id hex>" for one.
      const [mode, only] = readFileSync(file, 'utf8').trim().split(/\s+/) as [keyof typeof DetectTestMode, string | undefined];
      try {
        unlinkSync(file);
      } catch {
        /* already gone */
      }
      if (!(mode in DetectTestMode)) return this.log.warn(`unknown Detect test mode "${mode}"`);
      for (const id of this.detectHub?.detects.keys() ?? []) {
        if (only && id !== BigInt('0x' + only)) continue;
        this.detectHub?.setTestMode(id, mode).catch((e: Error) => this.log.warn(e.message));
      }
    });
  }

  private updateDetect(s: DetectState): void {
    const { Characteristic: C } = this.api.hap;
    const { contact, motion } = this.setupDetect(s.nodeId);
    if (s.open !== undefined) {
      contact.getCharacteristic(C.ContactSensorState).updateValue(s.open ? C.ContactSensorState.CONTACT_NOT_DETECTED : C.ContactSensorState.CONTACT_DETECTED);
    }
    contact.getCharacteristic(C.StatusTampered).updateValue(s.tampered ? C.StatusTampered.TAMPERED : C.StatusTampered.NOT_TAMPERED);
    contact.getCharacteristic(C.StatusActive).updateValue(s.online);
    motion.getCharacteristic(C.MotionDetected).updateValue(s.motion);
    motion.getCharacteristic(C.StatusActive).updateValue(s.online);
    if (s.battery || s.batteryReplace) {
      const svcs = this.setupDetect(s.nodeId);
      const volts = s.battery?.volts ?? (svcs.accessory.context.battery as { volts: number } | undefined)?.volts;
      this.updateBattery(svcs, volts, (s.batteryReplace ?? 1) > 1);
      if (s.battery && s.battery.volts !== svcs.accessory.context.battery?.volts) {
        svcs.accessory.context.battery = { volts: s.battery.volts, atMs: s.battery.atMs };
        this.api.updatePlatformAccessories([svcs.accessory]);
      }
    }
  }

  /** CR123A: about 3.2 V fresh; Detects misbehave below about 2.6 V (NSR's battery notes). */
  private updateBattery({ battery }: DetectServices, volts: number | undefined, replace: boolean): void {
    const { Characteristic: C } = this.api.hap;
    if (volts !== undefined) {
      const pct = Math.round(((volts - BATTERY_EMPTY_V) / (BATTERY_FULL_V - BATTERY_EMPTY_V)) * 100);
      battery.getCharacteristic(C.BatteryLevel).updateValue(Math.max(0, Math.min(100, pct)));
    }
    const low = replace || (volts !== undefined && volts < BATTERY_LOW_V);
    battery.getCharacteristic(C.StatusLowBattery).updateValue(low ? C.StatusLowBattery.BATTERY_LEVEL_LOW : C.StatusLowBattery.BATTERY_LEVEL_NORMAL);
  }
}

interface DetectServices {
  accessory: PlatformAccessory;
  contact: Service;
  motion: Service;
  battery: Service;
}

const BATTERY_FULL_V = 3.1;
const BATTERY_EMPTY_V = 2.6;
const BATTERY_LOW_V = 2.8;
