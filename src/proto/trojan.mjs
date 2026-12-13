import { sha224 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { readSocks } from '../addr.mjs';

export const trojanKey = password => utf8ToBytes(bytesToHex(sha224(utf8ToBytes(password))));

export function trojan(expectedKey) {
  return b => {
    if (b.length < 59) return null;
    for (let i = 0; i < 56; i++) if (b[i] !== expectedKey[i]) return { err: 'auth' };
    if (b[56] !== 13 || b[57] !== 10) return { err: 'fmt' };
    const command = b[58];
    if (command !== 1 && command !== 3) return { err: 'cmd' };
    const a = readSocks(b, 59);
    if (!a) return null;
    if (a.next + 2 > b.length) return null;
    if (b[a.next] !== 13 || b[a.next + 1] !== 10) return { err: 'fmt' };
    return { host: a.host, port: a.port, rest: b.subarray(a.next + 2), udpDns: command === 3 };
  };
}
