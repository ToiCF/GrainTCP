import { buildAeadHandshake, parseAeadHandshake, SECURITY, OPTION, COMMAND } from './proto/vmess.mjs';
import { createLegacyServerCodec } from './proto/ss.mjs';
import { createSS2022ServerCodec } from './proto/ss2022.mjs';
import { trojanSS } from './proto/trojan-ss.mjs';
import { decodeGostRequest } from './frame/gost.mjs';
import { GunDecoder } from './frame/gun.mjs';
import { SmuxDecoder } from './frame/smux.mjs';
import { MuxDecoder } from './frame/v2mux.mjs';
import { SingMuxDecoder } from './frame/singmux.mjs';
import { XudpDecoder } from './frame/xudp.mjs';

export const PROTOCOLS = Object.freeze({ vless: 'vless', trojan: 'trojan', vmess: 'vmess', ss: 'ss', ss2022: 'ss2022', 'trojan-ss': 'trojan-ss', gost: 'gost', gun: 'gun', smux: 'smux', 'v2mux': 'v2mux', 'singmux': 'singmux', xudp: 'xudp' });
export function createProtocol(name, options = {}) {
  switch (name) {
    case 'vmess': return { buildAeadHandshake, parse: input => parseAeadHandshake(input, options), SECURITY, OPTION, COMMAND };
    case 'ss': return createLegacyServerCodec(options);
    case 'ss2022': return createSS2022ServerCodec(options);
    case 'trojan-ss': return trojanSS(options);
    case 'gost': return { decode: input => decodeGostRequest(input) };
    case 'gun': return new GunDecoder(options);
    case 'smux': return new SmuxDecoder(options);
    case 'v2mux': return new MuxDecoder(options);
    case 'singmux': return new SingMuxDecoder(options);
    case 'xudp': return new XudpDecoder(options);
    default: throw new Error(`unsupported protocol: ${name}`);
  }
}
