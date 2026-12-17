const ALLOWED_ORIGINS = new Set(["app.example.com"]);
const wss = new WebSocketServer({
  port: 8080,
  maxPayload: 64 * 1024,
  verifyClient: (info, cb) => cb(ALLOWED_ORIGINS.has(info.origin)),
});
