import type { API } from 'homebridge';
import { NestSecurePlatform, PLATFORM_NAME, PLUGIN_NAME } from './platform';

export = (api: API): void => {
  api.registerPlatform(PLUGIN_NAME, PLATFORM_NAME, NestSecurePlatform);
};
