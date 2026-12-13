const concat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
const le16 = n => Uint8Array.of(n & 255, n >>> 8);
const le32 = n => Uint8Array.of(n & 255, (n >>> 8) & 255, (n >>> 16) & 255, n >>> 24);
export const encodeSmux = (version, command, sid, data = new Uint8Array()) => concat(Uint8Array.of(version, command), le16(data.length), le32(sid), data);
export class SmuxDecoder { #buf = new Uint8Array(); push(input) { this.#buf = concat(this.#buf, input); const out = []; while (this.#buf.length >= 8) { const n = this.#buf[2] | (this.#buf[3] << 8); if (n > 65535 || this.#buf.length < 8 + n) break; const b = this.#buf; out.push({ version: b[0], command: b[1], sid: b[4] | (b[5] << 8) | (b[6] << 16) | (b[7] << 24), data: b.slice(8, 8 + n) }); this.#buf = b.slice(8 + n); } return out; } }
