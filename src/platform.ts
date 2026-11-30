import { createServer, type Server } from 'node:net';
import type { API, DynamicPlatformPlugin, Logging, PlatformAccessory, PlatformConfig } from 'homebridge';

export const PLUGIN_NAME = 'homebridge-nest-secure';
export const PLATFORM_NAME = 'NestSecure';

/** Standard Weave port. The Guard reaches directory, pairing and gateway here. */
const DEFAULT_WEAVE_PORT = 11095;

export class NestSecurePlatform implements DynamicPlatformPlugin {
  private readonly accessories = new Map<string, PlatformAccessory>();
  private server?: Server;

  constructor(
    private readonly log: Logging,
    private readonly config: PlatformConfig,
    private readonly api: API,
  ) {
    this.api.on('didFinishLaunching', () => this.start());
    this.api.on('shutdown', () => this.server?.close());
  }

  configureAccessory(accessory: PlatformAccessory): void {
    this.accessories.set(accessory.UUID, accessory);
  }

  private start(): void {
    const port = Number(this.config.weavePort ?? DEFAULT_WEAVE_PORT);
    // Milestone 1 placeholder: accept Weave TCP connections and log them, so we can
    // confirm the Guard is reaching this Homebridge before any protocol work exists.
    this.server = createServer((socket) => {
      const peer = `${socket.remoteAddress}:${socket.remotePort}`;
      this.log.info(`Weave connection from ${peer}`);
      socket.on('data', (chunk: Buffer) => this.log.debug(`${peer} → ${chunk.length} bytes: ${chunk.subarray(0, 64).toString('hex')}`));
      socket.on('error', (err) => this.log.warn(`${peer}: ${err.message}`));
      socket.on('close', () => this.log.info(`Weave connection from ${peer} closed`));
    });
    this.server.on('error', (err) => this.log.error(`Weave listener on :${port} failed: ${err.message}`));
    this.server.listen(port, () => this.log.info(`Listening for Nest Guard on TCP :${port} (protocol not implemented yet)`));
  }
}
