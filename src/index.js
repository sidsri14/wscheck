// Audit WebSocket code text — servers, clients, handlers — for the shapes
// behind cross-site WebSocket hijacking and related failures: accept-all
// verifyClient, wildcard origins, insecure ws://, servers with no origin
// check at all, tokens in the URL query, unguarded JSON.parse on message
// handlers, and no maxPayload cap.
//
// It reads text with line-scoped regexes — no socket is opened, no message
// is sent, nothing runs. A comment marker or an exempt tag suppresses the
// finding. The README says so plainly: a clean report means "no obvious
// WebSocket hazard", not "the firewall is safe".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const textLine = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const commentLine = (line) => /^\s*(#|\/\/|\/\*|\*)/.test(line) || /wscheck:ignore|intentional|exempt/i.test(line);
const SERVER_CREATE = /new\s+WebSocketServer|new\s+WebSocket\.Server|WebSocketServer\s*\(/;

const filteredLines = (text, re) => linesWith(text, re).filter((n) => !commentLine(textLine(text, n)));

export const RULES = [
  {
    id: "Q001",
    severity: "high",
    title: "verifyClient accepts every origin",
    test(ctx) {
      const hits = filteredLines(ctx.text, /verifyClient\s*[:=]\s*(?:\(\s*\w*\s*\)\s*=>\s*true|function\s*\([^)]*\)\s*\{\s*return\s+true)/);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Verify the Origin against an allowlist (or check a session/token) inside verifyClient; returning true admits every site.",
  },
  {
    id: "Q002",
    severity: "high",
    title: "Wildcard origin allowed",
    test(ctx) {
      const hits = filteredLines(ctx.text, /(origin|origins|allowedOrigins)\s*[:=]\s*\[?\s*['"]\*['"]/i);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "List the exact origins allowed to open the socket; a wildcard disables the browser's origin protection for the upgrade request.",
  },
  {
    id: "Q003",
    severity: "high",
    title: "Insecure ws:// URL",
    test(ctx) {
      const hits = filteredLines(ctx.text, /ws:\/\/(?!localhost|127\.0\.0\.1|\[::1\])/i);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use wss:// (TLS) for non-local sockets; plaintext WebSocket URLs expose frames and cookies to anyone on the path.",
  },
  {
    id: "Q004",
    severity: "high",
    title: "WebSocket server with no origin check in file",
    test(ctx) {
      if (/origin/i.test(ctx.text)) return null;
      const hits = linesWith(ctx.text, SERVER_CREATE).filter((n) => !commentLine(textLine(ctx.text, n)));
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")} (no origin validation found)` : null;
    },
    fix: "Check the Origin header during the upgrade (verifyClient / allowRequest / allowedOrigins); otherwise any web page can connect with the victim's cookies (CSWSH).",
  },
  {
    id: "Q005",
    severity: "medium",
    title: "Auth token in the WebSocket URL query",
    test(ctx) {
      const hits = filteredLines(ctx.text, /ws[s]?:\/\/[^\s"'`]*[?&](token|auth|key)=/i);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Authenticate via cookie or a short-lived subprotocol/header token; URL query strings land in access logs and browser history.",
  },
  {
    id: "Q006",
    severity: "medium",
    title: "JSON.parse on a message handler with no try/catch",
    test(ctx) {
      if (!/JSON\.parse\s*\(/.test(ctx.text)) return null;
      if (!/(onmessage|addEventListener\s*\(\s*['"]message|\.on\s*\(\s*['"]message|socket\.on|ws\.on)/.test(ctx.text)) return null;
      if (/try\s*\{|\.catch\s*\(/.test(ctx.text)) return null;
      const hits = filteredLines(ctx.text, /JSON\.parse\s*\(/);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Wrap JSON.parse in try/catch and validate the shape; one malformed frame otherwise throws inside the handler (and can crash the process).",
  },
  {
    id: "Q007",
    severity: "low",
    title: "No maxPayload cap on the WebSocket server",
    test(ctx) {
      if (/maxPayload/i.test(ctx.text)) return null;
      const hits = linesWith(ctx.text, SERVER_CREATE).filter((n) => !commentLine(textLine(ctx.text, n)));
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")} (no maxPayload)` : null;
    },
    fix: "Set maxPayload (e.g. 64 KB); without a cap one client can allocate unbounded memory per frame.",
  },
  {
    id: "Q008",
    severity: "low",
    title: "Example marker suggests fixture, not live sockets",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (WS|WEBSOCKET)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking holes that tests never exercise.",
  },
];

export function auditText(text, options = {}) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text, files: options.files || null };
  void ctx.files;
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }
  return {
    schema: "wscheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `wscheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
