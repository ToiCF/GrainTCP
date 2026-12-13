export function isWebSocket(req) { return req.headers.get('Upgrade')?.toLowerCase() === 'websocket'; }
export function wsResponse(client) { return new Response(null, { status: 101, webSocket: client, headers: { 'Sec-WebSocket-Extensions': '' } }); }
export function readyResponse() { return new Response('GrainTCP ready'); }
