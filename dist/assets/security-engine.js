/*
 * DevPulse CSP & Security Headers Studio — Pure Client-Side Security Engine
 * Strict CSP compatible: zero network APIs, zero DOM mutations, zero eval.
 */
(function (rootScope) {
  "use strict";

  var CSP_DIRECTIVE_ORDER = [
    "default-src",
    "script-src",
    "style-src",
    "img-src",
    "font-src",
    "connect-src",
    "frame-src",
    "frame-ancestors",
    "object-src",
    "base-uri",
    "form-action",
    "worker-src",
    "manifest-src",
    "upgrade-insecure-requests",
    "report-to",
    "report-uri"
  ];

  var CSP_PRESETS = {
    strict_zero_upload: {
      label: "Zero-Upload Static / Privacy App",
      reportOnly: false,
      directives: {
        "default-src": "'none'",
        "script-src": "'self'",
        "style-src": "'self'",
        "img-src": "'self' data:",
        "font-src": "'self'",
        "connect-src": "'none'",
        "frame-src": "'none'",
        "frame-ancestors": "'none'",
        "object-src": "'none'",
        "base-uri": "'self'",
        "form-action": "'self'",
        "worker-src": "'none'",
        "manifest-src": "'self'",
        "upgrade-insecure-requests": true,
        "report-to": "",
        "report-uri": ""
      }
    },
    modern_spa_api: {
      label: "Modern SPA + First-Party API",
      reportOnly: false,
      directives: {
        "default-src": "'self'",
        "script-src": "'self'",
        "style-src": "'self'",
        "img-src": "'self' https: data:",
        "font-src": "'self' data:",
        "connect-src": "'self' https://api.example.com",
        "frame-src": "'none'",
        "frame-ancestors": "'none'",
        "object-src": "'none'",
        "base-uri": "'self'",
        "form-action": "'self'",
        "worker-src": "'self'",
        "manifest-src": "'self'",
        "upgrade-insecure-requests": true,
        "report-to": "csp-endpoint",
        "report-uri": ""
      }
    },
    saas_stripe: {
      label: "SaaS App + Stripe Checkout",
      reportOnly: false,
      directives: {
        "default-src": "'self'",
        "script-src": "'self' https://js.stripe.com",
        "style-src": "'self' 'unsafe-inline'",
        "img-src": "'self' https://*.stripe.com data:",
        "font-src": "'self'",
        "connect-src": "'self' https://api.stripe.com",
        "frame-src": "https://js.stripe.com https://hooks.stripe.com",
        "frame-ancestors": "'self'",
        "object-src": "'none'",
        "base-uri": "'self'",
        "form-action": "'self' https://checkout.stripe.com",
        "worker-src": "'self'",
        "manifest-src": "'self'",
        "upgrade-insecure-requests": true,
        "report-to": "",
        "report-uri": "/api/csp-report"
      }
    },
    legacy_audit_report_only: {
      label: "Rollout Audit (Report-Only)",
      reportOnly: true,
      directives: {
        "default-src": "'self'",
        "script-src": "'self' https://cdn.example.com",
        "style-src": "'self' 'unsafe-inline'",
        "img-src": "'self' https: data:",
        "font-src": "'self' https:",
        "connect-src": "'self' https://api.example.com",
        "frame-src": "'self'",
        "frame-ancestors": "'self'",
        "object-src": "'none'",
        "base-uri": "'self'",
        "form-action": "'self'",
        "worker-src": "'self'",
        "manifest-src": "'self'",
        "upgrade-insecure-requests": true,
        "report-to": "csp-endpoint",
        "report-uri": "https://reports.example.com/csp"
      }
    }
  };

  var HEADER_PRESETS = {
    hardened_aplus: [
      "HTTP/2 200",
      "Content-Type: text/html; charset=utf-8",
      "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'; upgrade-insecure-requests",
      "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
      "X-Content-Type-Options: nosniff",
      "X-Frame-Options: DENY",
      "Referrer-Policy: no-referrer",
      "Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()",
      "Cross-Origin-Opener-Policy: same-origin",
      "Cross-Origin-Resource-Policy: same-origin"
    ].join("\n"),
    standard_saas: [
      "HTTP/1.1 200 OK",
      "Server: nginx/1.24.0",
      "Content-Type: text/html; charset=utf-8",
      "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src * data:",
      "Strict-Transport-Security: max-age=15552000",
      "X-Content-Type-Options: nosniff",
      "X-Frame-Options: SAMEORIGIN",
      "Referrer-Policy: strict-origin-when-cross-origin"
    ].join("\n"),
    weak_legacy: [
      "HTTP/1.1 200 OK",
      "Server: Apache/2.4.57 (Ubuntu)",
      "X-Powered-By: Express",
      "Content-Type: text/html; charset=utf-8",
      "Access-Control-Allow-Origin: *",
      "Access-Control-Allow-Credentials: true",
      "Set-Cookie: sid=abc123; Path=/"
    ].join("\n")
  };

  var AI_BOT_CATALOG = [
    { id: "OAI-SearchBot", category: "search", description: "OpenAI search indexing & ChatGPT citations" },
    { id: "ChatGPT-User", category: "search", description: "User-triggered ChatGPT browsing & live retrieval" },
    { id: "PerplexityBot", category: "search", description: "Perplexity live answer citations & search index" },
    { id: "Claude-SearchBot", category: "search", description: "Anthropic search index for Claude answers" },
    { id: "Claude-User", category: "search", description: "User-triggered Claude live fetch" },
    { id: "Applebot", category: "search", description: "Apple Spotlight & Siri search indexing" },
    { id: "GPTBot", category: "training", description: "OpenAI foundation model training crawler" },
    { id: "ClaudeBot", category: "training", description: "Anthropic model training crawler" },
    { id: "Google-Extended", category: "training", description: "Google Gemini model training opt-out token" },
    { id: "CCBot", category: "training", description: "Common Crawl bulk open web dataset scraper" },
    { id: "Bytespider", category: "training", description: "ByteDance bulk AI training scraper" },
    { id: "meta-externalagent", category: "training", description: "Meta AI training & external web scraper" },
    { id: "Amazonbot", category: "training", description: "Amazon Alexa & AI training crawler" },
    { id: "Diffbot", category: "training", description: "Diffbot automated knowledge-graph scraper" }
  ];

  function normalizeWhitespace(value) {
    return String(value || "").replace(/\s+/g, " ").trim();
  }

  function escapeHtmlAttr(value) {
    return String(value || "")
      .replace(/&/g, "&amp;")
      .replace(/"/g, "&quot;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  function parseCspString(policyText) {
    var directives = {};
    var raw = String(policyText || "").trim();
    if (!raw) {
      return directives;
    }
    raw = raw.replace(/^Content-Security-Policy(?:-Report-Only)?\s*:\s*/i, "");
    var parts = raw.split(";");
    for (var i = 0; i < parts.length; i += 1) {
      var seg = normalizeWhitespace(parts[i]);
      if (!seg) {
        continue;
      }
      var tokens = seg.split(" ");
      var name = tokens[0].toLowerCase();
      if (name === "upgrade-insecure-requests" || name === "block-all-mixed-content") {
        directives[name] = true;
      } else {
        directives[name] = tokens.slice(1).join(" ");
      }
    }
    return directives;
  }

  function serializeCspDirectives(directivesMap) {
    var map = directivesMap || {};
    var segments = [];
    var seen = {};
    var i;
    for (i = 0; i < CSP_DIRECTIVE_ORDER.length; i += 1) {
      var key = CSP_DIRECTIVE_ORDER[i];
      seen[key] = true;
      if (!Object.prototype.hasOwnProperty.call(map, key)) {
        continue;
      }
      var val = map[key];
      if (val === true) {
        segments.push(key);
      } else if (typeof val === "string") {
        var clean = normalizeWhitespace(val);
        if (clean) {
          segments.push(key + " " + clean);
        }
      }
    }
    var extraKeys = Object.keys(map).sort();
    for (i = 0; i < extraKeys.length; i += 1) {
      var k = extraKeys[i].toLowerCase();
      if (seen[k]) {
        continue;
      }
      var v = map[extraKeys[i]];
      if (v === true) {
        segments.push(k);
      } else if (typeof v === "string" && normalizeWhitespace(v)) {
        segments.push(k + " " + normalizeWhitespace(v));
      }
    }
    return segments.join("; ");
  }

  function splitTokens(val) {
    var clean = normalizeWhitespace(val);
    return clean ? clean.split(" ") : [];
  }

  function auditCspDirectives(directivesMap, isReportOnly) {
    var map = directivesMap || {};
    var findings = [];
    var score = 100;

    function addFinding(severity, directive, title, detail, penalty) {
      findings.push({
        severity: severity,
        directive: directive,
        title: title,
        detail: detail
      });
      if (penalty > 0) {
        score = Math.max(0, score - penalty);
      }
    }

    var defaultSrc = splitTokens(map["default-src"]);
    var scriptSrc = splitTokens(map["script-src"]);
    var styleSrc = splitTokens(map["style-src"]);
    var objectSrc = splitTokens(map["object-src"]);
    var baseUri = splitTokens(map["base-uri"]);
    var frameAncestors = splitTokens(map["frame-ancestors"]);
    var connectSrc = splitTokens(map["connect-src"]);

    if (isReportOnly) {
      addFinding("warn", "header-mode", "Report-Only Mode Active", "Content-Security-Policy-Report-Only logs violations without blocking attacks. Enforce Content-Security-Policy once telemetry is clean.", 10);
    }

    if (defaultSrc.length === 0) {
      addFinding("high", "default-src", "Missing default-src Fallback", "Add default-src 'none' or default-src 'self' so unspecified fetch directives do not fall back to open.", 18);
    } else if (defaultSrc.indexOf("*") >= 0) {
      addFinding("critical", "default-src", "Wildcard (*) in default-src", "Wildcard fallback permits loading resources from arbitrary origins.", 25);
    } else {
      addFinding("pass", "default-src", "Restrictive default-src (" + defaultSrc.join(" ") + ")", "Fallback fetch directive restricts unlisted resource types.", 0);
    }

    var effectiveScript = scriptSrc.length > 0 ? scriptSrc : defaultSrc;
    if (effectiveScript.indexOf("'unsafe-inline'") >= 0) {
      addFinding("critical", "script-src", "Unsafe Inline Scripts ('unsafe-inline')", "Inline scripts neutralize XSS protection unless paired with strict nonces/hashes. Remove 'unsafe-inline' from script-src.", 28);
    } else if (effectiveScript.indexOf("'unsafe-eval'") >= 0) {
      addFinding("high", "script-src", "Unsafe Eval ('unsafe-eval')", "Allowing dynamic code evaluation via 'unsafe-eval' increases DOM XSS impact. Avoid 'unsafe-eval' in production.", 18);
    } else if (effectiveScript.indexOf("*") >= 0 || effectiveScript.indexOf("https:") >= 0 || effectiveScript.indexOf("http:") >= 0) {
      addFinding("high", "script-src", "Overly Broad script-src Origin", "Avoid '*', 'https:', or 'http:' in script-src because attackers can abuse hosted JSONP/CDN gadgets.", 20);
    } else if (effectiveScript.indexOf("data:") >= 0) {
      addFinding("high", "script-src", "data: URI Permitted in script-src", "Permitting data: in script-src allows base64 inline script injection.", 18);
    } else {
      addFinding("pass", "script-src", "Hardened script-src Policy", "No 'unsafe-inline', 'unsafe-eval', wildcard, or data: script execution allowed.", 0);
    }

    var effectiveStyle = styleSrc.length > 0 ? styleSrc : defaultSrc;
    if (effectiveStyle.indexOf("'unsafe-inline'") >= 0) {
      addFinding("warn", "style-src", "Inline Styles Allowed ('unsafe-inline')", "Prefer external stylesheets or nonces/hashes when possible to block CSS exfiltration.", 5);
    }

    if (objectSrc.indexOf("'none'") < 0 && !(objectSrc.length === 0 && defaultSrc.indexOf("'none'") >= 0)) {
      addFinding("medium", "object-src", "Missing object-src 'none'", "Explicitly set object-src 'none' to disable legacy Flash/PDF plugin execution vectors.", 10);
    } else {
      addFinding("pass", "object-src", "Legacy Plugins Disabled (object-src 'none')", "Plugin embeddings are cleanly blocked.", 0);
    }

    if (baseUri.length === 0) {
      addFinding("medium", "base-uri", "Missing base-uri Directive", "Add base-uri 'self' or 'none' to prevent <base> tag hijacking of relative script URLs.", 8);
    } else {
      addFinding("pass", "base-uri", "base-uri Locked (" + baseUri.join(" ") + ")", "Prevents base-tag relative URL hijacking.", 0);
    }

    if (frameAncestors.length === 0) {
      addFinding("medium", "frame-ancestors", "Missing frame-ancestors Directive", "Set frame-ancestors 'none' (or 'self') to prevent clickjacking in modern browsers.", 8);
    } else {
      addFinding("pass", "frame-ancestors", "Clickjacking Defense (" + frameAncestors.join(" ") + ")", "Framing origins are explicitly restricted.", 0);
    }

    if (connectSrc.indexOf("'none'") >= 0) {
      addFinding("pass", "connect-src", "Zero-Upload Network Isolation (connect-src 'none')", "Browser XHR, fetch, Beacon, and WebSocket outbound connections are completely blocked.", 0);
    } else if (connectSrc.indexOf("*") >= 0) {
      addFinding("warn", "connect-src", "Wildcard (*) in connect-src", "Restrict connect-src to explicit API origins rather than '*'.", 7);
    }

    var allDirectiveKeys = Object.keys(map);
    for (var i = 0; i < allDirectiveKeys.length; i += 1) {
      var dk = allDirectiveKeys[i];
      if (typeof map[dk] === "string" && /(^|\s)http:\/\//i.test(map[dk])) {
        addFinding("high", dk, "Plaintext http:// Origin in " + dk, "Replace http:// origins with https:// to avoid mixed-content downgrade.", 12);
      }
    }

    return {
      score: score,
      grade: scoreToGrade(score),
      findings: findings
    };
  }

  function buildCspPolicy(directivesMap, options) {
    var opts = options || {};
    var isReportOnly = Boolean(opts.reportOnly);
    var headerName = isReportOnly ? "Content-Security-Policy-Report-Only" : "Content-Security-Policy";
    var policyString = serializeCspDirectives(directivesMap);
    var audit = auditCspDirectives(directivesMap, isReportOnly);

    var metaNote = isReportOnly
      ? "<!-- Note: Content-Security-Policy-Report-Only and frame-ancestors require HTTP headers, not <meta> tags. -->\n"
      : "";
    var htmlMeta = metaNote + '<meta http-equiv="Content-Security-Policy" content="' + escapeHtmlAttr(policyString) + '">';

    var nginxSnippet = [
      "# Nginx server / location block",
      'add_header ' + headerName + ' "' + policyString.replace(/"/g, '\\"') + '" always;'
    ].join("\n");

    var cloudflareSnippet = [
      "# Cloudflare Pages / Netlify (_headers)",
      "/*",
      "  " + headerName + ": " + policyString
    ].join("\n");

    var vercelObj = {
      headers: [
        {
          source: "/(.*)",
          headers: [
            {
              key: headerName,
              value: policyString
            }
          ]
        }
      ]
    };

    var apacheSnippet = [
      "# Apache .htaccess / VirtualHost",
      "<IfModule mod_headers.c>",
      '  Header always set ' + headerName + ' "' + policyString.replace(/"/g, '\\"') + '"',
      "</IfModule>"
    ].join("\n");

    return {
      headerName: headerName,
      policyString: policyString,
      directives: directivesMap,
      audit: audit,
      snippets: {
        raw: headerName + ": " + policyString,
        html_meta: htmlMeta,
        nginx: nginxSnippet,
        cloudflare: cloudflareSnippet,
        vercel: JSON.stringify(vercelObj, null, 2),
        apache: apacheSnippet
      }
    };
  }

  function scoreToGrade(score) {
    if (score >= 95) { return "A+"; }
    if (score >= 88) { return "A"; }
    if (score >= 82) { return "A-"; }
    if (score >= 70) { return "B"; }
    if (score >= 55) { return "C"; }
    if (score >= 35) { return "D"; }
    return "F";
  }

  function parseRawHttpHeaders(rawText) {
    var lines = String(rawText || "").split(/\r?\n/);
    var headers = {};
    var multi = {};
    var statusLine = "";

    for (var i = 0; i < lines.length; i += 1) {
      var line = lines[i].trim();
      if (!line) {
        continue;
      }
      if (!statusLine && /^HTTP\/\d(?:\.\d)?\s+\d{3}/i.test(line)) {
        statusLine = line;
        continue;
      }
      var colonIdx = line.indexOf(":");
      if (colonIdx <= 0) {
        continue;
      }
      var name = line.slice(0, colonIdx).trim().toLowerCase();
      var val = line.slice(colonIdx + 1).trim();
      if (!multi[name]) {
        multi[name] = [];
      }
      multi[name].push(val);
      headers[name] = headers[name] ? headers[name] + "; " + val : val;
    }

    return {
      statusLine: statusLine,
      headers: headers,
      multi: multi
    };
  }

  function inspectHttpHeaders(rawText) {
    var parsed = parseRawHttpHeaders(rawText);
    var h = parsed.headers;
    var multi = parsed.multi;
    var checks = [];
    var score = 0;
    var maxScore = 100;

    // 1. Content-Security-Policy (28 pts)
    var cspVal = h["content-security-policy"] || "";
    var cspReportOnly = h["content-security-policy-report-only"] || "";
    var parsedCsp = parseCspString(cspVal);
    if (cspVal) {
      var cspAudit = auditCspDirectives(parsedCsp, false);
      var cspPts = Math.round((cspAudit.score / 100) * 28);
      score += cspPts;
      checks.push({
        header: "Content-Security-Policy",
        status: cspAudit.score >= 85 ? "pass" : "warn",
        points: cspPts,
        maxPoints: 28,
        value: cspVal,
        summary: cspAudit.score >= 85
          ? "Strong enforcing CSP detected (CSP sub-score " + cspAudit.score + "/100)."
          : "Enforcing CSP present but weakened (" + cspAudit.score + "/100). Review unsafe directives or missing base-uri/object-src.",
        recommendation: "Remove 'unsafe-inline'/'unsafe-eval', lock object-src 'none', base-uri 'self', and frame-ancestors 'none'."
      });
    } else if (cspReportOnly) {
      score += 8;
      checks.push({
        header: "Content-Security-Policy",
        status: "warn",
        points: 8,
        maxPoints: 28,
        value: cspReportOnly,
        summary: "Only Content-Security-Policy-Report-Only is set; violations are logged but not blocked.",
        recommendation: "Promote policy to enforcing Content-Security-Policy header once reports stabilize."
      });
    } else {
      checks.push({
        header: "Content-Security-Policy",
        status: "fail",
        points: 0,
        maxPoints: 28,
        value: "(missing)",
        summary: "Missing Content-Security-Policy leaves the application exposed to XSS and unauthorized script loads.",
        recommendation: "Add Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
      });
    }

    // 2. Strict-Transport-Security (18 pts)
    var hsts = h["strict-transport-security"] || "";
    if (!hsts) {
      checks.push({
        header: "Strict-Transport-Security",
        status: "fail",
        points: 0,
        maxPoints: 18,
        value: "(missing)",
        summary: "Missing HSTS allows first-hop SSL stripping and plaintext HTTP downgrade attacks.",
        recommendation: "Set Strict-Transport-Security: max-age=63072000; includeSubDomains; preload"
      });
    } else {
      var maxAgeMatch = /max-age\s*=\s*(\d+)/i.exec(hsts);
      var maxAge = maxAgeMatch ? parseInt(maxAgeMatch[1], 10) : 0;
      var hasSub = /includesubdomains/i.test(hsts);
      var hasPreload = /preload/i.test(hsts);
      var hstsPts = 0;
      if (maxAge >= 31536000) {
        hstsPts += 12;
      } else if (maxAge >= 86400) {
        hstsPts += 6;
      }
      if (hasSub) { hstsPts += 4; }
      if (hasPreload && maxAge >= 31536000 && hasSub) { hstsPts += 2; }
      score += hstsPts;
      checks.push({
        header: "Strict-Transport-Security",
        status: hstsPts >= 16 ? "pass" : "warn",
        points: hstsPts,
        maxPoints: 18,
        value: hsts,
        summary: maxAge >= 31536000
          ? "HSTS max-age >= 1 year (" + maxAge + "s)" + (hasSub ? " + includeSubDomains" : "") + (hasPreload ? " + preload" : "") + "."
          : "HSTS max-age (" + maxAge + "s) is below recommended 31536000 seconds (1 year).",
        recommendation: "Target max-age=63072000; includeSubDomains; preload."
      });
    }

    // 3. X-Content-Type-Options (12 pts)
    var xcto = (h["x-content-type-options"] || "").toLowerCase();
    if (xcto.indexOf("nosniff") >= 0) {
      score += 12;
      checks.push({
        header: "X-Content-Type-Options",
        status: "pass",
        points: 12,
        maxPoints: 12,
        value: h["x-content-type-options"],
        summary: "MIME-type sniffing protection (nosniff) is enabled.",
        recommendation: "Keep X-Content-Type-Options: nosniff on all responses."
      });
    } else {
      checks.push({
        header: "X-Content-Type-Options",
        status: "fail",
        points: 0,
        maxPoints: 12,
        value: h["x-content-type-options"] || "(missing)",
        summary: "Missing nosniff allows browsers to MIME-sniff uploaded or ambiguous files as executable scripts.",
        recommendation: "Set X-Content-Type-Options: nosniff"
      });
    }

    // 4. X-Frame-Options / frame-ancestors (12 pts)
    var xfo = (h["x-frame-options"] || "").toUpperCase();
    var hasFrameAncestors = Boolean(parsedCsp["frame-ancestors"]);
    if (/^(DENY|SAMEORIGIN)$/.test(xfo) || hasFrameAncestors) {
      var xfoPts = (xfo === "DENY" || (parsedCsp["frame-ancestors"] || "").indexOf("'none'") >= 0) ? 12 : 10;
      score += xfoPts;
      checks.push({
        header: "X-Frame-Options / frame-ancestors",
        status: "pass",
        points: xfoPts,
        maxPoints: 12,
        value: h["x-frame-options"] || ("CSP frame-ancestors " + parsedCsp["frame-ancestors"]),
        summary: "Clickjacking framing protection is active.",
        recommendation: "Keep both X-Frame-Options: DENY and CSP frame-ancestors 'none' (or 'self')."
      });
    } else {
      checks.push({
        header: "X-Frame-Options / frame-ancestors",
        status: "fail",
        points: 0,
        maxPoints: 12,
        value: h["x-frame-options"] || "(missing)",
        summary: "No clickjacking protection (missing X-Frame-Options and CSP frame-ancestors).",
        recommendation: "Set X-Frame-Options: DENY and CSP frame-ancestors 'none'."
      });
    }

    // 5. Referrer-Policy (10 pts)
    var rp = (h["referrer-policy"] || "").toLowerCase();
    var strongRp = ["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"];
    var rpMatched = false;
    for (var i = 0; i < strongRp.length; i += 1) {
      if (rp.indexOf(strongRp[i]) >= 0) {
        rpMatched = true;
        break;
      }
    }
    if (rpMatched) {
      score += 10;
      checks.push({
        header: "Referrer-Policy",
        status: "pass",
        points: 10,
        maxPoints: 10,
        value: h["referrer-policy"],
        summary: "Strong Referrer-Policy prevents sensitive path/query token leakage across origins.",
        recommendation: "Keep no-referrer or strict-origin-when-cross-origin."
      });
    } else if (rp) {
      score += 4;
      checks.push({
        header: "Referrer-Policy",
        status: "warn",
        points: 4,
        maxPoints: 10,
        value: h["referrer-policy"],
        summary: "Weak Referrer-Policy may leak full URLs or tokens to external domains.",
        recommendation: "Upgrade to Referrer-Policy: no-referrer or strict-origin-when-cross-origin."
      });
    } else {
      checks.push({
        header: "Referrer-Policy",
        status: "fail",
        points: 0,
        maxPoints: 10,
        value: "(missing)",
        summary: "Missing Referrer-Policy relies on browser defaults.",
        recommendation: "Set Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)."
      });
    }

    // 6. Permissions-Policy (8 pts)
    var pp = h["permissions-policy"] || h["feature-policy"] || "";
    if (pp) {
      score += 8;
      checks.push({
        header: "Permissions-Policy",
        status: "pass",
        points: 8,
        maxPoints: 8,
        value: pp,
        summary: "Browser hardware/sensor API permissions are explicitly restricted.",
        recommendation: "Continue restricting camera, microphone, geolocation, and payment APIs."
      });
    } else {
      checks.push({
        header: "Permissions-Policy",
        status: "warn",
        points: 0,
        maxPoints: 8,
        value: "(missing)",
        summary: "Missing Permissions-Policy leaves camera/microphone/geolocation delegation unrestricted for embedded contexts.",
        recommendation: "Set Permissions-Policy: camera=(), microphone=(), geolocation=()"
      });
    }

    // 7. Cross-Origin Isolation (COOP / CORP) (7 pts)
    var coop = (h["cross-origin-opener-policy"] || "").toLowerCase();
    var corp = (h["cross-origin-resource-policy"] || "").toLowerCase();
    var isoPts = 0;
    if (coop.indexOf("same-origin") >= 0) { isoPts += 4; }
    if (corp.indexOf("same-origin") >= 0 || corp.indexOf("same-site") >= 0) { isoPts += 3; }
    score += isoPts;
    checks.push({
      header: "COOP / CORP Cross-Origin Isolation",
      status: isoPts >= 6 ? "pass" : (isoPts > 0 ? "warn" : "warn"),
      points: isoPts,
      maxPoints: 7,
      value: [h["cross-origin-opener-policy"], h["cross-origin-resource-policy"]].filter(Boolean).join(" | ") || "(missing)",
      summary: isoPts >= 6
        ? "Cross-Origin-Opener-Policy and Cross-Origin-Resource-Policy mitigate Spectre/window-opener leaks."
        : "Missing COOP/CORP headers; consider adding same-origin isolation for sensitive apps.",
      recommendation: "Set Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Resource-Policy: same-origin."
    });

    // 8. Server / Stack Fingerprinting Hygiene (5 pts)
    var serverHdr = h["server"] || "";
    var poweredBy = h["x-powered-by"] || h["x-aspnet-version"] || "";
    var exposesVersion = /\d+\.\d+/.test(serverHdr) || Boolean(poweredBy);
    if (!exposesVersion) {
      score += 5;
      checks.push({
        header: "Fingerprint Hygiene (Server / X-Powered-By)",
        status: "pass",
        points: 5,
        maxPoints: 5,
        value: serverHdr || "(clean / hidden)",
        summary: "No server version banner or X-Powered-By runtime fingerprint exposed.",
        recommendation: "Keep server tokens minimal and suppress X-Powered-By."
      });
    } else {
      checks.push({
        header: "Fingerprint Hygiene (Server / X-Powered-By)",
        status: "warn",
        points: 0,
        maxPoints: 5,
        value: [serverHdr ? "Server: " + serverHdr : "", poweredBy ? "X-Powered-By: " + poweredBy : ""].filter(Boolean).join(" | "),
        summary: "Response exposes exact runtime/server version numbers to automated scanners.",
        recommendation: "Set server_tokens off (Nginx), ServerTokens Prod (Apache), and remove X-Powered-By."
      });
    }

    // 9. CORS & Set-Cookie Guardrails (penalties)
    var acao = h["access-control-allow-origin"] || "";
    var acac = (h["access-control-allow-credentials"] || "").toLowerCase();
    if (acao === "*" && acac === "true") {
      score = Math.max(0, score - 12);
      checks.push({
        header: "CORS Guardrail",
        status: "fail",
        points: -12,
        maxPoints: 0,
        value: "ACA-Origin: * + ACA-Credentials: true",
        summary: "Dangerous CORS combination detected (wildcard origin with credentials).",
        recommendation: "Never combine Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true; allowlist exact origins."
      });
    }

    var cookies = multi["set-cookie"] || [];
    if (cookies.length > 0) {
      var weakCookies = [];
      for (var c = 0; c < cookies.length; c += 1) {
        var ck = cookies[c];
        if (!/;\s*secure/i.test(ck) || !/;\s*httponly/i.test(ck) || !/;\s*samesite=/i.test(ck)) {
          weakCookies.push(ck.split("=")[0]);
        }
      }
      if (weakCookies.length > 0) {
        score = Math.max(0, score - 8);
        checks.push({
          header: "Set-Cookie Security Flags",
          status: "fail",
          points: -8,
          maxPoints: 0,
          value: weakCookies.join(", "),
          summary: "Cookie(s) missing Secure, HttpOnly, or SameSite attributes: " + weakCookies.join(", "),
          recommendation: "Append ; Secure; HttpOnly; SameSite=Lax (or Strict) to every session cookie."
        });
      } else {
        checks.push({
          header: "Set-Cookie Security Flags",
          status: "pass",
          points: 0,
          maxPoints: 0,
          value: cookies.length + " cookie(s) hardened",
          summary: "All Set-Cookie headers include Secure, HttpOnly, and SameSite flags.",
          recommendation: "Maintain strict cookie flags on all auth tokens."
        });
      }
    }

    score = Math.max(0, Math.min(100, score));
    var grade = scoreToGrade(score);

    var targetCsp = cspVal || "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests";
    var remediationHeaders = [
      ["Content-Security-Policy", targetCsp],
      ["Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"],
      ["X-Content-Type-Options", "nosniff"],
      ["X-Frame-Options", "DENY"],
      ["Referrer-Policy", "strict-origin-when-cross-origin"],
      ["Permissions-Policy", "camera=(), microphone=(), geolocation=()"],
      ["Cross-Origin-Opener-Policy", "same-origin"],
      ["Cross-Origin-Resource-Policy", "same-origin"]
    ];

    var nginxLines = ["# Recommended Nginx security headers (add inside server {} block)", "server_tokens off;"];
    var cfLines = ["# Cloudflare Pages / Netlify (_headers)", "/*"];
    var vercelHeaders = [];
    var apacheLines = ["# Apache .htaccess / VirtualHost", "<IfModule mod_headers.c>", "  Header unset X-Powered-By"];

    for (var r = 0; r < remediationHeaders.length; r += 1) {
      var rk = remediationHeaders[r][0];
      var rv = remediationHeaders[r][1];
      nginxLines.push('add_header ' + rk + ' "' + rv.replace(/"/g, '\\"') + '" always;');
      cfLines.push("  " + rk + ": " + rv);
      vercelHeaders.push({ key: rk, value: rv });
      apacheLines.push('  Header always set ' + rk + ' "' + rv.replace(/"/g, '\\"') + '"');
    }
    apacheLines.push("</IfModule>");

    return {
      statusLine: parsed.statusLine || "HTTP Response",
      headerCount: Object.keys(h).length,
      score: score,
      maxScore: maxScore,
      grade: grade,
      checks: checks,
      remediation: {
        nginx: nginxLines.join("\n"),
        cloudflare: cfLines.join("\n"),
        vercel: JSON.stringify({ headers: [{ source: "/(.*)", headers: vercelHeaders }] }, null, 2),
        apache: apacheLines.join("\n")
      }
    };
  }

  function generateSecurityTxt(options) {
    var opts = options || {};
    var contactsRaw = String(opts.contacts || "mailto:security@example.com\nhttps://example.com/security-report");
    var contactLines = contactsRaw.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
    var expires = String(opts.expires || "").trim();
    var encryption = String(opts.encryption || "").trim();
    var acknowledgments = String(opts.acknowledgments || "").trim();
    var preferredLanguages = String(opts.preferredLanguages || "en").trim();
    var canonical = String(opts.canonical || "https://example.com/.well-known/security.txt").trim();
    var policy = String(opts.policy || "").trim();
    var hiring = String(opts.hiring || "").trim();
    var csaf = String(opts.csaf || "").trim();

    var errors = [];
    var warnings = [];
    var lines = [
      "# RFC 9116 Vulnerability Disclosure Policy",
      "# Serve at: /.well-known/security.txt (UTF-8, text/plain; charset=utf-8)",
      ""
    ];

    if (contactLines.length === 0) {
      errors.push("RFC 9116 requires at least one Contact field (mailto:, https://, or tel:).");
    } else {
      for (var i = 0; i < contactLines.length; i += 1) {
        var c = contactLines[i];
        if (!/^(mailto:|https:\/\/|tel:)/i.test(c)) {
          errors.push("Contact '" + c + "' should start with mailto:, https://, or tel:.");
        }
        lines.push("Contact: " + c);
      }
    }

    if (!expires) {
      errors.push("RFC 9116 requires an Expires timestamp in ISO-8601 format (e.g., 2027-06-09T00:00:00Z).");
    } else {
      var expMs = Date.parse(expires);
      if (isNaN(expMs)) {
        errors.push("Expires value '" + expires + "' is not a valid ISO-8601 date-time.");
      } else {
        var nowMs = Date.now();
        var daysDiff = (expMs - nowMs) / 86400000;
        if (daysDiff < 0) {
          errors.push("Expires timestamp is in the past; crawlers treat this security.txt as expired.");
        } else if (daysDiff > 366) {
          warnings.push("RFC 9116 recommends setting Expires less than 1 year in the future.");
        }
      }
      lines.push("Expires: " + expires);
    }

    function pushOptionalHttps(fieldName, value) {
      if (!value) { return; }
      if (!/^https:\/\//i.test(value)) {
        warnings.push(fieldName + " should use an https:// URI per RFC 9116 transport security.");
      }
      lines.push(fieldName + ": " + value);
    }

    pushOptionalHttps("Encryption", encryption);
    pushOptionalHttps("Acknowledgments", acknowledgments);
    if (preferredLanguages) {
      lines.push("Preferred-Languages: " + preferredLanguages);
    }
    pushOptionalHttps("Canonical", canonical);
    pushOptionalHttps("Policy", policy);
    pushOptionalHttps("Hiring", hiring);
    pushOptionalHttps("CSAF", csaf);

    return {
      text: lines.join("\n") + "\n",
      valid: errors.length === 0,
      errors: errors,
      warnings: warnings
    };
  }

  function generateAiRobotsTxt(options) {
    var opts = options || {};
    var botPolicies = opts.botPolicies || {};
    var sitemapUrl = String(opts.sitemapUrl || "https://example.com/sitemap.xml").trim();
    var llmsTxtUrl = String(opts.llmsTxtUrl || "https://example.com/llms.txt").trim();
    var sensitivePaths = String(opts.sensitivePaths || "/admin/\n/.env\n/.git/\n/api/internal/").split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
    var wildcardAllow = opts.wildcardAllow !== false;
    var crawlDelay = String(opts.crawlDelay || "").trim();

    var lines = [
      "# AI Crawler & Security Path Policy (robots.txt)",
      "# Generated locally with zero server uploads"
    ];
    if (llmsTxtUrl) {
      lines.push("# LLM Markdown Index: " + llmsTxtUrl);
    }
    lines.push("");

    lines.push("User-agent: *");
    lines.push(wildcardAllow ? "Allow: /" : "Disallow: /");
    for (var s = 0; s < sensitivePaths.length; s += 1) {
      lines.push("Disallow: " + sensitivePaths[s]);
    }
    if (crawlDelay && /^\d+$/.test(crawlDelay)) {
      lines.push("Crawl-delay: " + crawlDelay);
    }
    lines.push("");

    var allowedCount = 0;
    var blockedCount = 0;

    for (var i = 0; i < AI_BOT_CATALOG.length; i += 1) {
      var bot = AI_BOT_CATALOG[i];
      var decision = botPolicies[bot.id];
      if (!decision) {
        decision = bot.category === "search" ? "allow" : "disallow";
      }
      lines.push("# " + bot.description + " (" + bot.category + ")");
      lines.push("User-agent: " + bot.id);
      if (decision === "allow") {
        lines.push("Allow: /");
        for (var p = 0; p < sensitivePaths.length; p += 1) {
          lines.push("Disallow: " + sensitivePaths[p]);
        }
        allowedCount += 1;
      } else {
        lines.push("Disallow: /");
        blockedCount += 1;
      }
      lines.push("");
    }

    if (sitemapUrl) {
      lines.push("Sitemap: " + sitemapUrl);
    }

    return {
      text: lines.join("\n") + "\n",
      allowedCount: allowedCount,
      blockedCount: blockedCount,
      totalBots: AI_BOT_CATALOG.length
    };
  }

  var api = {
    CSP_DIRECTIVE_ORDER: CSP_DIRECTIVE_ORDER,
    CSP_PRESETS: CSP_PRESETS,
    HEADER_PRESETS: HEADER_PRESETS,
    AI_BOT_CATALOG: AI_BOT_CATALOG,
    parseCspString: parseCspString,
    serializeCspDirectives: serializeCspDirectives,
    auditCspDirectives: auditCspDirectives,
    buildCspPolicy: buildCspPolicy,
    parseRawHttpHeaders: parseRawHttpHeaders,
    inspectHttpHeaders: inspectHttpHeaders,
    generateSecurityTxt: generateSecurityTxt,
    generateAiRobotsTxt: generateAiRobotsTxt
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  if (rootScope) {
    rootScope.CspSecurityStudioEngine = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
