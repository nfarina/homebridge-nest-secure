import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { API, Characteristic, DynamicPlatformPlugin, Logging, PlatformAccessory, PlatformConfig, Service } from 'homebridge';
import { loadEndpointCredentials, type EndpointCredentials } from './weave/cert';
import { ServiceEndpoint } from './weave/constants';
import { WeaveServer } from './weave/server';
import { GuardService, type GuardState } from './guard/service';
import { KeyStore } from './guard/keystore';
import { fetchFabricSecret } from './guard/fabric';
import type { GuardSettings } from './guard/settings';

export const PLUGIN_NAME = 'homebridge-nest-secure';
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
}

export class NestSecurePlatform implements DynamicPlatformPlugin {
  private readonly accessories = new Map<string, PlatformAccessory>();
  private server?: WeaveServer;
  private guard?: GuardService;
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
      log: { info: (m) => this.log.info(m), warn: (m) => this.log.warn(m), debug: (m) => this.log.debug(m) },
      // Read the fabric secret (needed for PINs) when the Guard opens its tunnel, unless we already have
      // it for this fabric (a factory reset + re-enrollment creates a new fabric).
      onTunnelOpen: ({ peerNodeId, fabricId, remoteAddress }) => {
        if (peerNodeId === guardNodeId && remoteAddress) void this.ensureFabricSecret(remoteAddress, guardNodeId, accessToken, fabricId);
      },
    });
    this.guard = new GuardService(this.server.node, guardNodeId, () => this.settings());
    this.guard.on('state', (s) => this.updateAccessory(s));

    await this.server.listenTcp(directoryPort);
    if (gatewayPort !== directoryPort) await this.server.listenTcp(gatewayPort);
    this.log.info(`Weave service for Guard ${c.guardNodeId} on TCP :${directoryPort}/:${gatewayPort}, advertising ${host}`);
    this.setupAccessory();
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
      keys,
    };
  }

  // ---------------------------------------------------------------------------
  // HomeKit
  // ---------------------------------------------------------------------------

  private securityService?: Service;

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
    svc.getCharacteristic(Target).onSet(async (value) => {
      const mode = value === Target.AWAY_ARM ? 'away' : value === Target.STAY_ARM ? 'home' : 'off';
      const actor = this.config.users?.[0]?.name;
      if (!this.guard || !this.keystore || !actor) {
        this.log.warn('Cannot arm/disarm from HomeKit: configure at least one keypad user');
        throw new this.api.hap.HapStatusError(this.api.hap.HAPStatus.SERVICE_COMMUNICATION_FAILURE);
      }
      try {
        await this.guard.setArmMode(mode, this.keystore.userId(actor));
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
    svc.getCharacteristic(C.StatusFault).updateValue(s.online && s.blockingIssues.length === 0 ? C.StatusFault.NO_FAULT : C.StatusFault.GENERAL_FAULT);
    (svc.getCharacteristic(C.StatusTampered) as Characteristic).updateValue(C.StatusTampered.NOT_TAMPERED);
  }
}
