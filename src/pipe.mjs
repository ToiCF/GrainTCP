export function makeBodyStream() {
  let controller;
  const stream = new ReadableStream({ start(c) { controller = c; } });
  return { stream, push(chunk) { controller.enqueue(chunk); }, close() { controller.close(); } };
}

export function makePipe(req) {
  const pair = new TransformStream();
  return {
    inbound: req.body || new ReadableStream(),
    readable: pair.readable,
    writer: pair.writable.getWriter(),
    async send(chunk) { await this.writer.write(chunk); },
    async close() { try { await this.writer.close(); } catch {} }
  };
}

export async function collect(readable) {
  const r = readable.getReader(), out = [];
  for (;;) { const { done, value } = await r.read(); if (done) break; out.push(value); }
  return out;
}
