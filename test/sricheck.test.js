import test from "node:test";
import assert from "node:assert/strict";
import {
  extractElements,
  auditHtml,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const hit = (html, id) => auditHtml(html).findings.filter((f) => f.rule === id).length;

const clean = () => `<!doctype html><html><head>
<link rel="stylesheet" href="/app.css" integrity="sha384-AAA" crossorigin="anonymous">
</head><body>
<script src="https://cdn.example.com/app.js" integrity="sha384-BBB" crossorigin="anonymous"></script>
<a href="/docs">Docs</a>
</body></html>`;

test("clean HTML produces no findings", () => {
  const report = auditHtml(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("extractElements rejects bad input and skips comments", () => {
  assert.throws(() => extractElements(null), TypeError);
  assert.throws(() => extractElements("   "), TypeError);
  const els = extractElements(`<!-- <script src="https://x.example/a.js"></script> --><a href="/x">y</a>`);
  assert.equal(els.filter((e) => e.tag === "script").length, 0);
  assert.equal(els.filter((e) => e.tag === "a").length, 1);
});

test("I001 flags external scripts without integrity", () => {
  assert.equal(hit(`<script src="https://cdn.example.com/a.js"></script>`, "I001"), 1);
  assert.equal(hit(clean(), "I001"), 0);
  assert.equal(hit(`<script>console.log(1)</script>`, "I001"), 0);
});

test("I002 flags external stylesheets without integrity", () => {
  assert.equal(hit(`<link rel="stylesheet" href="https://cdn.example.com/a.css">`, "I002"), 1);
  assert.equal(hit(clean(), "I002"), 0);
});

test("I003 flags http: script sources", () => {
  assert.equal(hit(`<script src="http://cdn.example.com/a.js" integrity="sha384-X" crossorigin="anonymous"></script>`, "I003"), 1);
  assert.equal(hit(clean(), "I003"), 0);
});

test("I004 flags inline event handlers", () => {
  assert.equal(hit(`<button onclick="go()">x</button>`, "I004"), 1);
  assert.equal(hit(clean(), "I004"), 0);
});

test("I005 flags javascript: URLs", () => {
  assert.equal(hit(`<a href="javascript:alert(1)">x</a>`, "I005"), 1);
  assert.equal(hit(clean(), "I005"), 0);
});

test("I006 flags target=_blank without noopener", () => {
  assert.equal(hit(`<a href="https://x.example" target="_blank">x</a>`, "I006"), 1);
  assert.equal(hit(`<a href="https://x.example" target="_blank" rel="noopener">x</a>`, "I006"), 0);
});

test("I007 flags unnonced inline scripts only", () => {
  assert.equal(hit(`<script>var a = 1;</script>`, "I007"), 1);
  assert.equal(hit(`<script nonce="abc">var a = 1;</script>`, "I007"), 0);
});

test("I008 flags base tags", () => {
  assert.equal(hit(`<base href="https://app.example/">`, "I008"), 1);
  assert.equal(hit(clean(), "I008"), 0);
});

test("one page can raise several findings", () => {
  const bad = `<script src="https://cdn.example.com/a.js"></script><a href="javascript:alert(1)" target="_blank">x</a>`;
  const report = auditHtml(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("I001"));
  assert.ok(rules.includes("I005"));
  assert.ok(rules.includes("I006"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditHtml(`<script src="https://cdn.example.com/a.js"></script>`));
  assert.match(text, /I001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["I001", "I002", "I003", "I004", "I005", "I006", "I007", "I008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditHtml(42), TypeError);
  assert.throws(() => extractElements(null), TypeError);
});
