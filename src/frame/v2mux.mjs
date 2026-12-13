const concat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
const u16 = n => Uint8Array.of(n >>> 8, n & 255);
export function encodeMuxNew(id = 0, host = '127.0.0.1', port = 0, udp = false) { const h = host === '127.0.0.1' ? Uint8Array.of(1, 127, 0, 0, 1) : concat(Uint8Array.of(2, host.length), new TextEncoder().encode(host)); const body = concat(Uint8Array.of(id >>> 8, id & 255, 1, 0, udp ? 2 : 1), u16(port), h); return concat(u16(body.length), body); }
export const encodeMuxData = (id, data) => concat(u16(4), u16(id), Uint8Array.of(2, 1), u16(data.length), data);
export const encodeMuxEnd = id => concat(u16(4), u16(id), Uint8Array.of(3, 0));
export class MuxDecoder {
  #buf = new Uint8Array();
  push(input) {
    this.#buf = concat(this.#buf, input); const out = [];
    while (this.#buf.length >= 4) {
      const n = (this.#buf[0] << 8) | this.#buf[1]; if (n > 65535 || this.#buf.length < 2 + n) break;
      const f = this.#buf.slice(2, 2 + n); if (f.length < 4) throw new Error('mux frame short');
      const id = (f[0] << 8) | f[1], status = f[2], option = f[3]; let total = 2 + n;
      if (status === 2 && option === 1) {
        if (this.#buf.length < total + 2) break;
        const l = (this.#buf[total] << 8) | this.#buf[total + 1]; if (l > 65535 || this.#buf.length < total + 2 + l) break;
        out.push({ id, status, data: this.#buf.slice(total + 2, total + 2 + l) }); total += 2 + l;
      } else out.push({ id, status, option });
      this.#buf = this.#buf.slice(total);
    }
    return out;
  }
}
