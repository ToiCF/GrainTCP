const concat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
const varint = n => { const out = []; do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; out.push(b); } while (n); return Uint8Array.from(out); };

export function encodeGun(data) {
  const body = concat(Uint8Array.of(0), Uint8Array.of(0, 0, 0, 0), Uint8Array.of(0x0a), varint(data.length), data);
  new DataView(body.buffer, body.byteOffset + 1, 4).setUint32(0, body.length - 5);
  return body;
}

export class GunDecoder {
  #buf = new Uint8Array();
  push(input) {
    const b = concat(this.#buf, input); const out = []; let o = 0;
    while (b.length - o >= 6) {
      const len = new DataView(b.buffer, b.byteOffset + o + 1, 4).getUint32(0); if (len > 16 * 1024 * 1024) throw new Error('gun frame too large');
      if (b.length - o < 5 + len) break; if (b[o] !== 0 || b[o + 5] !== 0x0a) throw new Error('invalid gun frame');
      let p = o + 6, shift = 0, n = 0, c; do { if (p >= o + 5 + len || shift > 28) throw new Error('invalid gun varint'); c = b[p++]; n |= (c & 0x7f) << shift; shift += 7; } while (c & 0x80);
      const end = p + n; if (end !== o + 5 + len) throw new Error('gun frame length mismatch'); out.push(b.slice(p, end)); o = end;
    }
    this.#buf = b.slice(o); return out;
  }
}
