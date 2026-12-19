import { readVmess } from '../addr.mjs';

export const VLESS_VERSION = 0;

export function vless(expectedId) {
  return b => {
    if (b.length < 17) return null;
    if (b[0] !== VLESS_VERSION && b[0] !== 1) return { err: 'version' };
    for (let i = 0; i < 16; i++) if (b[1 + i] !== expectedId[i]) return { err: 'auth' };
    if (b.length < 18) return null;
    const addonsLen = b[17];
    const commandAt = 18 + addonsLen;
    if (commandAt >= b.length) return null;
    const command = b[commandAt];
    if (command !== 1) return { err: 'cmd' };
    const address = readVmess(b, commandAt + 1);
    if (!address) return null;
    return { host: address.host, port: address.port, rest: b.subarray(address.next), reply: Uint8Array.of(b[0], 0) };
  };
}
