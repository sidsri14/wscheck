import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `const ALLOWED_ORIGINS = new Set(["app.example.com"]);
const wss = new WebSocketServer({
  port: 8080,
  maxPayload: 64 * 1024,
  verifyClient: (info, cb) => cb(ALLOWED_ORIGINS.has(info.origin)),
});`;

test("an origin-checked server with maxPayload produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("Q001 flags accept-all verifyClient", () => {
  assert.equal(hit(`new WebSocketServer({ verifyClient: (info) => true });`, "Q001"), 1);
  assert.equal(hit(clean(), "Q001"), 0);
});

test("Q002 flags wildcard origin", () => {
  assert.equal(hit(`new WebSocketServer({ origin: "*" });`, "Q002"), 1);
  assert.equal(hit(clean(), "Q002"), 0);
});

test("Q003 flags ws:// URLs", () => {
  assert.equal(hit(`const sock = new WebSocket("ws://api.example.com/socket");`, "Q003"), 1);
  assert.equal(hit(clean(), "Q003"), 0);
});

test("Q004 flags servers with no origin check", () => {
  assert.equal(hit(`const wss = new WebSocketServer({ port: 8080 });`, "Q004"), 1);
  assert.equal(hit(clean(), "Q004"), 0);
});

test("Q005 flags tokens in the query string", () => {
  assert.equal(hit(`const sock = new WebSocket("wss://app.example.com/ws?token=" + t);`, "Q005"), 1);
  assert.equal(hit(clean(), "Q005"), 0);
});

test("Q006 flags unguarded JSON.parse in message handlers", () => {
  assert.equal(hit(`ws.on("message", (msg) => { const d = JSON.parse(msg); });`, "Q006"), 1);
  assert.equal(hit(clean(), "Q006"), 0);
});

test("Q007 flags servers without maxPayload", () => {
  assert.equal(hit(`new WebSocketServer({ port: 8080 });`, "Q007"), 1);
  assert.equal(hit(`new WebSocketServer({ port: 8080, maxPayload: 65536 });`, "Q007"), 0);
});

test("Q008 flags self-declared examples", () => {
  assert.equal(hit(`// EXAMPLE ONLY - DO NOT USE`, "Q008"), 1);
  assert.equal(hit(clean(), "Q008"), 0);
});

test("commented lines stay silent", () => {
  assert.equal(hit(`// new WebSocketServer({ origin: "*" });`, "Q002"), 0);
  assert.equal(hit(`# const sock = new WebSocket("ws://x");`, "Q003"), 0);
});

test("one file can raise several findings", () => {
  const bad = `new WebSocketServer({ origin: "*" });
const sock = new WebSocket("ws://api.example.com/socket");
// EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("Q002"));
  assert.ok(rules.includes("Q003"));
  assert.ok(rules.includes("Q008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`new WebSocketServer({ origin: "*" });`));
  assert.match(text, /Q002/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["Q001", "Q002", "Q003", "Q004", "Q005", "Q006", "Q007", "Q008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
