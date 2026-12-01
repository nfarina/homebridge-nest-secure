/**
 * Secrets the plugin keeps between runs, in Homebridge's storage directory (mode 600):
 * service-generated application keys, the Guard's fabric secret, and stable user ids.
 */
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { randomBytes } from 'node:crypto';
import type { GuardKeys } from './settings';

interface Stored {
  fabricSecret?: string;
  /** Fabric the secret belongs to (hex). */
  fabricId?: string;
  epochKey: string;
  masterKeyPhysical: string;
  masterKeyStructure: string;
  masterKeyControl: string;
  userIds: Record<string, string>;
}

export class KeyStore {
  private data: Stored;

  constructor(private readonly path: string) {
    if (existsSync(path)) {
      this.data = JSON.parse(readFileSync(path, 'utf8')) as Stored;
      this.data.userIds ??= {};
    } else {
      this.data = {
        epochKey: randomBytes(32).toString('hex'),
        masterKeyPhysical: randomBytes(32).toString('hex'),
        masterKeyStructure: randomBytes(32).toString('hex'),
        masterKeyControl: randomBytes(32).toString('hex'),
        userIds: {},
      };
      this.save();
    }
  }

  private save(): void {
    mkdirSync(dirname(this.path), { recursive: true });
    const tmp = this.path + '.tmp';
    writeFileSync(tmp, JSON.stringify(this.data, null, 2) + '\n', { mode: 0o600 });
    renameSync(tmp, this.path);
    chmodSync(this.path, 0o600);
  }

  /** True if we hold the secret for this fabric (any secret if the fabric isn't known). */
  hasFabricSecret(fabricId?: bigint): boolean {
    if (!this.data.fabricSecret) return false;
    if (fabricId === undefined) return true;
    return this.data.fabricId !== undefined && BigInt('0x' + this.data.fabricId) === fabricId;
  }

  setFabricSecret(secret: Buffer, fabricId?: bigint): void {
    this.data.fabricSecret = secret.toString('hex');
    this.data.fabricId = fabricId?.toString(16);
    this.save();
  }

  /** All keys, or undefined until the fabric secret has been read from the Guard. */
  keys(): GuardKeys | undefined {
    if (!this.data.fabricSecret) return undefined;
    const b = (h: string) => Buffer.from(h, 'hex');
    return {
      fabricSecret: b(this.data.fabricSecret),
      epochKey: b(this.data.epochKey),
      masterKeyPhysical: b(this.data.masterKeyPhysical),
      masterKeyStructure: b(this.data.masterKeyStructure),
      masterKeyControl: b(this.data.masterKeyControl),
    };
  }

  /** A stable 64-bit user id per user name. */
  userId(name: string): bigint {
    let id = this.data.userIds[name];
    if (!id) {
      id = '18b43000' + randomBytes(4).toString('hex');
      this.data.userIds[name] = id;
      this.save();
    }
    return BigInt('0x' + id);
  }
}
