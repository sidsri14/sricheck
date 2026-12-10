// Audit HTML for subresource integrity gaps before a compromised CDN owns your page.
//
// SRI fails in boring, repeatable ways: an external <script> with no integrity
// hash so a compromised CDN serves anything, the same for stylesheets, an
// http: source that downgrades on the wire, inline event handlers that bypass
// the policy model entirely, javascript: URLs, and target=_blank without
// rel=noopener so the new page gets window.opener.
//
// It reads the HTML text you give it. It does not fetch the resources, verify
// hashes, run the page, or know which scripts you trust. The README says so.

const TAG = /<([A-Za-z][A-Za-z0-9]*)\b([^>]*?)(\/?)>/gi;
const ATTR = /([A-Za-z-:]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'`>]+)))?/g;

function parseAttrs(raw) {
  const attrs = {};
  let m;
  ATTR.lastIndex = 0;
  while ((m = ATTR.exec(raw)) !== null) {
    const name = m[1].toLowerCase();
    attrs[name] = m[2] ?? m[3] ?? m[4] ?? "";
  }
  return attrs;
}

export function extractElements(html) {
  if (typeof html !== "string") throw new TypeError("html must be a string");
  if (html.trim() === "") throw new TypeError("html is empty");
  const clean = html.replace(/<!--[\s\S]*?-->/g, "");
  const elements = [];
  let m;
  TAG.lastIndex = 0;
  while ((m = TAG.exec(clean)) !== null) {
    const tag = m[1].toLowerCase();
    const attrs = parseAttrs(m[2] || "");
    const src = attrs.src || attrs.href || null;
    elements.push({ tag, attrs, src, raw: m[0].slice(0, 120) });
  }
  return elements;
}

const isExternal = (url) => typeof url === "string" && (/^https?:\/\//i.test(url) || /^\/\//.test(url));
const isHttp = (url) => typeof url === "string" && /^http:\/\//i.test(url);

const WEIGHT = { high: 10, medium: 5, low: 2 };

export const RULES = [
  {
    id: "I001",
    severity: "high",
    title: "External script without integrity",
    test(ctx) {
      const bad = ctx.elements.filter((e) => e.tag === "script" && e.src && isExternal(e.src) && !e.attrs.integrity);
      if (!bad.length) return null;
      return bad.slice(0, 6).map((e) => e.src.slice(0, 60)).join(", ");
    },
    fix: "Add integrity=\"sha384-…\" plus crossorigin=\"anonymous\"; without it a compromised CDN serves anything as your code.",
  },
  {
    id: "I002",
    severity: "high",
    title: "External stylesheet without integrity",
    test(ctx) {
      const bad = ctx.elements.filter((e) => e.tag === "link" && /stylesheet/i.test(e.attrs.rel || "") && e.src && isExternal(e.src) && !e.attrs.integrity);
      if (!bad.length) return null;
      return bad.slice(0, 6).map((e) => e.src.slice(0, 60)).join(", ");
    },
    fix: "Pin stylesheets with integrity too; CSS can exfiltrate data attribute-by-attribute through url() selectors.",
  },
  {
    id: "I003",
    severity: "high",
    title: "Subresource loaded over http:",
    test(ctx) {
      const bad = ctx.elements.filter((e) => (e.tag === "script" || e.tag === "link") && e.src && isHttp(e.src));
      if (!bad.length) return null;
      return bad.slice(0, 6).map((e) => e.src.slice(0, 60)).join(", ");
    },
    fix: "Load everything over https://; an http: script is a network attacker waiting on the wire.",
  },
  {
    id: "I004",
    severity: "medium",
    title: "Inline event handler",
    test(ctx) {
      const bad = [];
      for (const e of ctx.elements) {
        const inline = Object.keys(e.attrs).filter((a) => a.startsWith("on") && a.length > 2);
        if (inline.length) bad.push(`<${e.tag}> ${inline.slice(0, 3).join(",")}`);
      }
      return bad.length ? bad.slice(0, 6).join("; ") : null;
    },
    fix: "Move behaviour to external scripts and use addEventListener; inline handlers bypass the CSP model that SRI belongs to.",
  },
  {
    id: "I005",
    severity: "medium",
    title: "javascript: URL",
    test(ctx) {
      const bad = ctx.elements.filter((e) => e.src && /^\s*javascript\s*:/i.test(e.src));
      if (!bad.length) return null;
      return bad.map((e) => `<${e.tag}>`).join(", ");
    },
    fix: "Never use javascript: URLs; they execute in the page context and no integrity hash can cover them.",
  },
  {
    id: "I006",
    severity: "medium",
    title: "target=_blank without rel=noopener",
    test(ctx) {
      const bad = ctx.elements.filter((e) => e.tag === "a" && String(e.attrs.target || "").toLowerCase() === "_blank" && !/noopener/i.test(e.attrs.rel || ""));
      if (!bad.length) return null;
      return `${bad.length} link(s)`;
    },
    fix: "Add rel=\"noopener\" (or noreferrer) to every target=_blank; without it the new page gets window.opener on yours.",
  },
  {
    id: "I007",
    severity: "low",
    title: "Inline <script> without nonce",
    test(ctx) {
      const bad = ctx.inlineScripts.filter((s) => !s.nonce);
      return bad.length ? `${bad.length} inline block(s)` : null;
    },
    fix: "Give inline scripts a nonce and require it in script-src; an unnonced inline block is either necessary (then bless it) or removable.",
  },
  {
    id: "I008",
    severity: "low",
    title: "Base tag present",
    test(ctx) {
      const bad = ctx.elements.filter((e) => e.tag === "base");
      return bad.length ? `${bad.length} <base> tag(s)` : null;
    },
    fix: "Avoid <base> unless the app genuinely needs it; combined with an injection it re-targets every relative URL on the page.",
  },
];

export function auditHtml(html) {
  const elements = extractElements(html);
  const inlineScripts = [];
  const inlineRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  let m;
  while ((m = inlineRe.exec(html)) !== null) {
    if (!/src\s*=/i.test(m[1])) {
      const nonce = /nonce\s*=\s*["']?([^"'\s>]+)/i.exec(m[1]);
      inlineScripts.push({ nonce: nonce ? nonce[1] : null });
    }
  }
  const ctx = { elements, inlineScripts };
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
    schema: "sricheck/report/v1",
    elements: elements.length,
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
    `sricheck ${report.schema} elements=${report.elements}`,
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
