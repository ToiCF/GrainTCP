
export function proxyList(raw) {
  return String(raw || '').split(',').map(s => s.trim()).filter(Boolean).map(v => {
    let h = v, p = 443;
    if (v.startsWith('[')) {
      const m = /^\[([^\]]+)\](?::(\d+))?$/.exec(v);
      if (!m) return null;
      h = m[1]; p = +(m[2] || 443);
    } else {
      const i = v.lastIndexOf(':');
      if (i > -1 && /^\d+$/.test(v.slice(i + 1))) { h = v.slice(0, i); p = +v.slice(i + 1); }
    }
    return h && p > 0 && p < 65536 ? { h, p } : null;
  }).filter(Boolean);
}

const sprout = (f, h, p, s = f.connect({ hostname: h, port: p })) => s.opened.then(() => s);
export const raceSprout = (f, h, p, concur = 4) => {
  if (!f?.connect) return Promise.reject(new Error('connect unavailable'));
  if (concur <= 1) return sprout(f, h, p);
  const ts = Array(concur).fill().map(() => sprout(f, h, p));
  return Promise.any(ts).then(w => { ts.forEach(t => t.then(s => s !== w && s.close(), () => {})); return w; });
};

export const dial = async (f, h, p, rawProxy, concur = 4) => {
  try { return await raceSprout(f, h, p, concur); } catch (e) {
    if (e?.code === 'DESTINATION_DENIED' || e?.errors?.some(x=>x?.code==='DESTINATION_DENIED') || p!==443) throw e;
    const ps = proxyList(rawProxy); if (!ps.length) throw e;
    let last = e;
    for (let i = 0; i < ps.length; i += concur) {
      try {
        const batch = ps.slice(i, i + concur), ts = batch.map(x => sprout(f, x.h, x.p));
        const w = await Promise.any(ts);
        ts.forEach(t => t.then(s => s !== w && s.close(), () => {}));
        return w;
      } catch (x) { last = x; }
    }
    throw last;
  }
};

export function uuidBytes(uuid) {
  const hex = uuid.replaceAll('-', '');
  if (!/^[0-9a-f]{32}$/i.test(hex)) throw new Error('invalid UUID');
  return Uint8Array.from(hex.match(/../g), x => parseInt(x, 16));
}
