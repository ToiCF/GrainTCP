const dec = new TextDecoder();
const v6 = b => Array.from({ length: 8 }, (_, i) => ((b[i * 2] << 8) | b[i * 2 + 1]).toString(16)).join(':');

// SOCKS5 address layout: type, address, port (big-endian).
export function readSocks(b, o = 0) {
  if (o >= b.length) return null;
  const t = b[o++];
  let host;
  if (t === 1) {
    if (o + 4 + 2 > b.length) return null;
    host = b.subarray(o, o + 4).join('.'); o += 4;
  } else if (t === 3) {
    if (o >= b.length) return null;
    const l = b[o++];
    if (o + l + 2 > b.length) return null;
    host = dec.decode(b.subarray(o, o + l)); o += l;
  } else if (t === 4) {
    if (o + 16 + 2 > b.length) return null;
    host = v6(b.subarray(o, o + 16)); o += 16;
  } else return null;
  return { host, port: (b[o] << 8) | b[o + 1], next: o + 2 };
}

// VMess/VLESS address layout: port, type, address.
export function readVmess(b, o = 0) {
  if (o + 3 > b.length) return null;
  const port = (b[o] << 8) | b[o + 1]; o += 2;
  const t = b[o++];
  let host;
  if (t === 1) {
    if (o + 4 > b.length) return null;
    host = b.subarray(o, o + 4).join('.'); o += 4;
  } else if (t === 2) {
    if (o >= b.length) return null;
    const l = b[o++];
    if (o + l > b.length) return null;
    host = dec.decode(b.subarray(o, o + l)); o += l;
  } else if (t === 3) {
    if (o + 16 > b.length) return null;
    host = v6(b.subarray(o, o + 16)); o += 16;
  } else return null;
  return { host, port, next: o };
}
