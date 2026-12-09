(function () {
  "use strict";

  var Engine = typeof globalThis !== "undefined" && globalThis.CspSecurityStudioEngine
    ? globalThis.CspSecurityStudioEngine
    : require("../src/js/security-engine.js");

  function assert(cond, msg) {
    if (!cond) {
      throw new Error("ASSERTION FAILED: " + msg);
    }
  }

  function assertIncludes(haystack, needle, msg) {
    if (String(haystack).indexOf(needle) < 0) {
      throw new Error("ASSERTION FAILED (" + msg + "): expected " + JSON.stringify(needle) + " in:\n" + haystack);
    }
  }

  // Test 1: Strict Zero-Upload CSP preset scores 100 / A+ and exports all 6 targets
  var strictPreset = Engine.CSP_PRESETS.strict_zero_upload;
  var csp1 = Engine.buildCspPolicy(strictPreset.directives, { reportOnly: strictPreset.reportOnly });
  assert(csp1.audit.score === 100, "Strict CSP should score 100, got " + csp1.audit.score);
  assert(csp1.audit.grade === "A+", "Strict CSP should grade A+");
  assertIncludes(csp1.snippets.raw, "Content-Security-Policy: default-src 'none'", "Raw header prefix");
  assertIncludes(csp1.snippets.html_meta, '<meta http-equiv="Content-Security-Policy"', "HTML meta tag");
  assertIncludes(csp1.snippets.nginx, "add_header Content-Security-Policy", "Nginx snippet");
  assertIncludes(csp1.snippets.cloudflare, "Content-Security-Policy: default-src 'none'", "Cloudflare _headers snippet");
  assertIncludes(csp1.snippets.vercel, '"key": "Content-Security-Policy"', "Vercel JSON snippet");
  assertIncludes(csp1.snippets.apache, "Header always set Content-Security-Policy", "Apache snippet");

  // Test 2: Weak CSP string parsing & risk auditing flags unsafe-inline, unsafe-eval, and missing directives
  var weakParsed = Engine.parseCspString("Content-Security-Policy: default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval' http://cdn.example.com");
  var weakAudit = Engine.auditCspDirectives(weakParsed, false);
  assert(weakAudit.score < 30, "Weak CSP should score <30, got " + weakAudit.score);
  assert(weakAudit.grade === "F", "Weak CSP should grade F");
  var titles = weakAudit.findings.map(function (f) { return f.title; }).join(" | ");
  assertIncludes(titles, "Wildcard (*) in default-src", "Flags wildcard default-src");
  assertIncludes(titles, "Unsafe Inline Scripts", "Flags unsafe-inline");
  assertIncludes(titles, "Missing object-src 'none'", "Flags missing object-src");
  assertIncludes(titles, "Missing base-uri Directive", "Flags missing base-uri");
  assertIncludes(titles, "Plaintext http:// Origin", "Flags plaintext http origin");

  // Test 3: HTTP Security Header Grader A+ vs F
  var gradeAPlus = Engine.inspectHttpHeaders(Engine.HEADER_PRESETS.hardened_aplus);
  assert(gradeAPlus.score >= 95 && gradeAPlus.grade === "A+", "Hardened preset must grade A+, got " + gradeAPlus.grade + " (" + gradeAPlus.score + ")");
  assert(gradeAPlus.remediation.nginx.indexOf("Strict-Transport-Security") >= 0, "Nginx remediation included");
  assert(gradeAPlus.remediation.cloudflare.indexOf("X-Content-Type-Options: nosniff") >= 0, "Cloudflare remediation included");
  assert(gradeAPlus.remediation.apache.indexOf("Header always set") >= 0, "Apache remediation included");
  var vercelParsed = JSON.parse(gradeAPlus.remediation.vercel);
  assert(vercelParsed.headers[0].headers.length === 8, "Vercel remediation JSON valid with 8 headers");

  var gradeF = Engine.inspectHttpHeaders(Engine.HEADER_PRESETS.weak_legacy);
  assert(gradeF.score < 35 && gradeF.grade === "F", "Weak legacy preset must grade F, got " + gradeF.grade + " (" + gradeF.score + ")");
  var checkHeaders = gradeF.checks.map(function (c) { return c.header + ":" + c.status; }).join(" | ");
  assertIncludes(checkHeaders, "CORS Guardrail:fail", "Detects CORS wildcard + credentials");
  assertIncludes(checkHeaders, "Set-Cookie Security Flags:fail", "Detects insecure Set-Cookie");
  assertIncludes(checkHeaders, "Fingerprint Hygiene (Server / X-Powered-By):warn", "Detects Server/X-Powered-By leakage");

  // Test 4: RFC 9116 security.txt validation (valid vs expired/missing contact)
  var futureIso = new Date(Date.now() + 180 * 86400000).toISOString().replace(/\.\d{3}Z$/, "Z");
  var secOk = Engine.generateSecurityTxt({
    contacts: "mailto:security@devpulselabs.io\nhttps://devpulselabs.io/security",
    expires: futureIso,
    encryption: "https://devpulselabs.io/pgp.asc",
    preferredLanguages: "en, ja",
    canonical: "https://devpulselabs.io/.well-known/security.txt"
  });
  assert(secOk.valid === true && secOk.errors.length === 0, "Valid security.txt should have 0 errors");
  assertIncludes(secOk.text, "Contact: mailto:security@devpulselabs.io", "Contact line emitted");
  assertIncludes(secOk.text, "Expires: " + futureIso, "Expires line emitted");

  var secBad = Engine.generateSecurityTxt({
    contacts: "security@example.com",
    expires: "2020-01-01T00:00:00Z"
  });
  assert(secBad.valid === false && secBad.errors.length === 2, "Should flag invalid contact scheme and expired date");

  // Test 5: 14-Bot AI Crawler robots.txt policy builder
  var robots = Engine.generateAiRobotsTxt({
    sitemapUrl: "https://example.com/sitemap.xml",
    llmsTxtUrl: "https://example.com/llms.txt",
    sensitivePaths: "/admin/\n/.env"
  });
  assert(robots.totalBots === 14, "Catalog must contain 14 AI crawlers");
  assert(robots.allowedCount === 6 && robots.blockedCount === 8, "Default search-only allows 6 and blocks 8");
  assertIncludes(robots.text, "User-agent: OAI-SearchBot\nAllow: /", "Allows OAI-SearchBot");
  assertIncludes(robots.text, "User-agent: GPTBot\nDisallow: /", "Blocks GPTBot");
  assertIncludes(robots.text, "Disallow: /.env", "Includes sensitive path disallow");
  assertIncludes(robots.text, "Sitemap: https://example.com/sitemap.xml", "Includes Sitemap");

  print("ALL_JS_TESTS_PASSED=5");
})();
