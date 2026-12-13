export function parseClientHello() {
  let st = 2, need = 0, hb = 0, h3 = 0;
  return {
    get enabled() { return st === 1; },
    up(u) { if (st === 2 && u.byteLength) st = u[0] === 22 && u[1] === 3 ? 1 : 0; },
    min() { return st !== 1 ? 1 : need || (hb ? 5 - hb : 1); },
    feed(v) {
      if (st === 2) st = 0;
      if (st !== 1) return;
      for (let i = 0; i < v.length;) {
        if (need) { const n = Math.min(need, v.length - i); need -= n; i += n; continue; }
        const c = v[i++];
        if (hb === 0) { if (c < 20 || c > 24) return void (st = 0); hb = 1; }
        else if (hb === 1) { if (c !== 3) return void (st = 0); hb = 2; }
        else if (hb === 2) { if (c > 4) return void (st = 0); hb = 3; }
        else if (hb === 3) { h3 = c; hb = 4; }
        else { const l = (h3 << 8) | c; if (l > 18432) return void (st = 0); need = l; hb = 0; }
      }
    }
  };
}

export const tlsRecords = (...records) => records.map(r => Uint8Array.from(r));
export const makeClientHello = () => Uint8Array.of(22, 3, 1);
