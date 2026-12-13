import { readSocks, readVmess } from './addr.mjs';
import { vless } from './proto/vless.mjs';

export const VLESS_VERSION = 1;
export const makeVless = vless;
export { readSocks, readVmess };
