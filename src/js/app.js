/*
 * DevPulse CSP & Security Headers Studio — Zero-Upload Browser Controller
 * Strict CSP compatible: no inline scripts, DOM textContent/createElement only, zero eval, connect-src 'none'.
 */
(function () {
  "use strict";

  var Engine = typeof globalThis !== "undefined" ? globalThis.CspSecurityStudioEngine : null;

  var DIRECTIVE_INPUT_IDS = {
    "default-src": "cspDefaultSrc",
    "script-src": "cspScriptSrc",
    "style-src": "cspStyleSrc",
    "img-src": "cspImgSrc",
    "font-src": "cspFontSrc",
    "connect-src": "cspConnectSrc",
    "frame-src": "cspFrameSrc",
    "frame-ancestors": "cspFrameAncestors",
    "object-src": "cspObjectSrc",
    "base-uri": "cspBaseUri",
    "form-action": "cspFormAction",
    "worker-src": "cspWorkerSrc",
    "manifest-src": "cspManifestSrc",
    "report-to": "cspReportTo",
    "report-uri": "cspReportUri"
  };

  var state = {
    activeMode: "csp",
    cspOutputTarget: "cloudflare",
    graderSnippetTarget: "nginx",
    botDecisions: {},
    lastCspResult: null,
    lastGraderResult: null,
    lastSecTxtResult: null,
    lastRobotsResult: null
  };

  function byId(id) {
    return typeof document !== "undefined" && document.getElementById ? document.getElementById(id) : null;
  }

  function clearChildren(el) {
    while (el && el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function showToast(msg) {
    var toast = byId("toastMsg");
    if (!toast) {
      return;
    }
    toast.textContent = msg;
    toast.classList.remove("hidden");
    if (typeof setTimeout === "function") {
      setTimeout(function () {
        toast.classList.add("hidden");
      }, 2500);
    }
  }

  function applyTheme(theme) {
    if (typeof document === "undefined" || !document.documentElement) {
      return;
    }
    var next = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    var btn = byId("themeToggleBtn");
    if (btn) {
      btn.textContent = next === "dark" ? "Light Theme" : "Dark Theme";
    }
    try {
      if (typeof localStorage !== "undefined") {
        localStorage.setItem("devpulse_csp_studio_theme", next);
      }
    } catch (_e) {
      // Ignore storage errors
    }
  }

  function initTheme() {
    var saved = "light";
    try {
      if (typeof localStorage !== "undefined") {
        var raw = localStorage.getItem("devpulse_csp_studio_theme");
        if (raw === "dark" || raw === "light") {
          saved = raw;
        }
      }
    } catch (_e) {
      saved = "light";
    }
    applyTheme(saved);
    var btn = byId("themeToggleBtn");
    if (btn) {
      btn.addEventListener("click", function () {
        var cur = document.documentElement.getAttribute("data-theme") || "light";
        applyTheme(cur === "dark" ? "light" : "dark");
      });
    }
  }

  function fallbackCopy(content, label) {
    if (typeof document === "undefined" || !document.body) {
      return;
    }
    var ta = document.createElement("textarea");
    ta.value = content;
    ta.className = "sr-only-copy";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      showToast((label || "Output") + " copied to clipboard.");
    } catch (_e) {
      showToast("Copy failed — select and copy manually.");
    }
    document.body.removeChild(ta);
  }

  function copyText(text, label) {
    var content = String(text || "");
    if (!content) {
      showToast("Nothing to copy yet.");
      return;
    }
    if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(content).then(
        function () { showToast((label || "Output") + " copied to clipboard."); },
        function () { fallbackCopy(content, label); }
      );
      return;
    }
    fallbackCopy(content, label);
  }

  function downloadFile(content, filename, mimeType) {
    if (typeof Blob === "undefined" || typeof URL === "undefined" || typeof document === "undefined") {
      return;
    }
    var blob = new Blob([content], { type: mimeType || "text/plain;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    if (typeof setTimeout === "function") {
      setTimeout(function () {
        URL.revokeObjectURL(url);
      }, 1000);
    }
  }

  function makeBadgeClass(severity) {
    if (severity === "pass") { return "pill pill-success"; }
    if (severity === "warn" || severity === "medium") { return "pill pill-warn"; }
    return "pill pill-danger";
  }

  function appendFindingRow(container, badgeText, severity, titleText, detailText) {
    var row = document.createElement("div");
    row.className = "finding-row";

    var left = document.createElement("div");
    var titleEl = document.createElement("div");
    titleEl.className = "finding-title";
    titleEl.textContent = titleText;
    var detailEl = document.createElement("div");
    detailEl.className = "finding-detail";
    detailEl.textContent = detailText;
    left.appendChild(titleEl);
    left.appendChild(detailEl);

    var badge = document.createElement("span");
    badge.className = makeBadgeClass(severity);
    badge.textContent = badgeText;

    row.appendChild(left);
    row.appendChild(badge);
    container.appendChild(row);
  }

  function switchMode(mode) {
    state.activeMode = mode;
    var modeMap = {
      csp: { panel: "panelCsp", btn: "modeTabCsp" },
      grader: { panel: "panelGrader", btn: "modeTabGrader" },
      policies: { panel: "panelPolicies", btn: "modeTabPolicies" }
    };
    Object.keys(modeMap).forEach(function (k) {
      var panel = byId(modeMap[k].panel);
      var btn = byId(modeMap[k].btn);
      if (panel) {
        if (k === mode) { panel.classList.remove("hidden"); }
        else { panel.classList.add("hidden"); }
      }
      if (btn) {
        if (k === mode) { btn.classList.add("active"); }
        else { btn.classList.remove("active"); }
      }
    });
  }

  // --- Module 1: CSP Builder & Auditor ---
  function readCspDirectivesFromUi() {
    var map = {};
    Object.keys(DIRECTIVE_INPUT_IDS).forEach(function (dirName) {
      var el = byId(DIRECTIVE_INPUT_IDS[dirName]);
      if (el && el.value.trim()) {
        map[dirName] = el.value.trim();
      }
    });
    var upgradeEl = byId("cspUpgradeInsecure");
    if (upgradeEl && upgradeEl.checked) {
      map["upgrade-insecure-requests"] = true;
    }
    return map;
  }

  function applyCspPreset(presetKey) {
    if (!Engine || !Engine.CSP_PRESETS[presetKey]) {
      return;
    }
    var preset = Engine.CSP_PRESETS[presetKey];
    var dirs = preset.directives || {};
    Object.keys(DIRECTIVE_INPUT_IDS).forEach(function (dirName) {
      var el = byId(DIRECTIVE_INPUT_IDS[dirName]);
      if (el) {
        el.value = typeof dirs[dirName] === "string" ? dirs[dirName] : "";
      }
    });
    var upgradeEl = byId("cspUpgradeInsecure");
    if (upgradeEl) {
      upgradeEl.checked = Boolean(dirs["upgrade-insecure-requests"]);
    }
    var reportOnlyEl = byId("cspReportOnlyCheckbox");
    if (reportOnlyEl) {
      reportOnlyEl.checked = Boolean(preset.reportOnly);
    }
    refreshCspBuilder();
  }

  function renderCspSnippet() {
    if (!state.lastCspResult) {
      return;
    }
    var target = state.cspOutputTarget;
    var mapBtns = {
      raw: "cspOutRawBtn",
      html_meta: "cspOutMetaBtn",
      nginx: "cspOutNginxBtn",
      cloudflare: "cspOutCloudflareBtn",
      vercel: "cspOutVercelBtn",
      apache: "cspOutApacheBtn"
    };
    Object.keys(mapBtns).forEach(function (k) {
      var btn = byId(mapBtns[k]);
      if (btn) {
        if (k === target) { btn.classList.add("active"); }
        else { btn.classList.remove("active"); }
      }
    });
    var outArea = byId("cspOutputArea");
    if (outArea) {
      outArea.value = state.lastCspResult.snippets[target] || state.lastCspResult.snippets.raw;
    }
  }

  function refreshCspBuilder() {
    if (!Engine) {
      return;
    }
    var dirs = readCspDirectivesFromUi();
    var reportOnlyEl = byId("cspReportOnlyCheckbox");
    var isReportOnly = reportOnlyEl ? Boolean(reportOnlyEl.checked) : false;
    var res = Engine.buildCspPolicy(dirs, { reportOnly: isReportOnly });
    state.lastCspResult = res;

    var rawHeaderPreview = byId("cspRawStringInput");
    if (rawHeaderPreview && document.activeElement !== rawHeaderPreview) {
      rawHeaderPreview.value = res.policyString;
    }

    var scoreEl = byId("cspScoreValue");
    var gradeEl = byId("cspGradePill");
    if (scoreEl) {
      scoreEl.textContent = res.audit.score + " / 100";
    }
    if (gradeEl) {
      gradeEl.textContent = "Grade " + res.audit.grade;
      gradeEl.className = "pill " + (res.audit.score >= 85 ? "pill-success" : (res.audit.score >= 65 ? "pill-warn" : "pill-danger"));
    }

    var findingsWrap = byId("cspFindingsList");
    if (findingsWrap) {
      clearChildren(findingsWrap);
      for (var i = 0; i < res.audit.findings.length; i += 1) {
        var f = res.audit.findings[i];
        appendFindingRow(findingsWrap, f.severity.toUpperCase(), f.severity, f.title + " (" + f.directive + ")", f.detail);
      }
    }

    renderCspSnippet();
  }

  function importRawCspString() {
    if (!Engine) {
      return;
    }
    var rawEl = byId("cspRawStringInput");
    if (!rawEl) {
      return;
    }
    var parsed = Engine.parseCspString(rawEl.value);
    Object.keys(DIRECTIVE_INPUT_IDS).forEach(function (dirName) {
      var el = byId(DIRECTIVE_INPUT_IDS[dirName]);
      if (el) {
        el.value = typeof parsed[dirName] === "string" ? parsed[dirName] : "";
      }
    });
    var upgradeEl = byId("cspUpgradeInsecure");
    if (upgradeEl) {
      upgradeEl.checked = Boolean(parsed["upgrade-insecure-requests"]);
    }
    refreshCspBuilder();
    showToast("Parsed CSP directives into visual editor.");
  }

  // --- Module 2: HTTP Security Header Grader ---
  function renderGraderSnippet() {
    if (!state.lastGraderResult) {
      return;
    }
    var target = state.graderSnippetTarget;
    var btnMap = {
      nginx: "graderFixNginxBtn",
      cloudflare: "graderFixCloudflareBtn",
      vercel: "graderFixVercelBtn",
      apache: "graderFixApacheBtn"
    };
    Object.keys(btnMap).forEach(function (k) {
      var btn = byId(btnMap[k]);
      if (btn) {
        if (k === target) { btn.classList.add("active"); }
        else { btn.classList.remove("active"); }
      }
    });
    var outEl = byId("graderFixOutputArea");
    if (outEl) {
      outEl.value = state.lastGraderResult.remediation[target] || "";
    }
  }

  function refreshHeaderGrader() {
    if (!Engine) {
      return;
    }
    var inputEl = byId("rawHeadersInput");
    if (!inputEl) {
      return;
    }
    var res = Engine.inspectHttpHeaders(inputEl.value);
    state.lastGraderResult = res;

    var badge = byId("graderGradeBadge");
    if (badge) {
      badge.textContent = res.grade;
      badge.className = "grade-badge grade-" + res.grade.charAt(0);
    }

    var scoreEl = byId("graderScoreValue");
    if (scoreEl) {
      scoreEl.textContent = res.score + " / " + res.maxScore;
    }

    var metaEl = byId("graderMetaSummary");
    if (metaEl) {
      metaEl.textContent = res.statusLine + " · " + res.headerCount + " unique header(s) parsed locally";
    }

    var checksWrap = byId("graderChecksList");
    if (checksWrap) {
      clearChildren(checksWrap);
      for (var i = 0; i < res.checks.length; i += 1) {
        var c = res.checks[i];
        var ptsLabel = c.maxPoints > 0 ? (c.points + "/" + c.maxPoints + " pts") : (c.points + " pts");
        var detail = "Observed: " + c.value + " — " + c.summary + " Fix: " + c.recommendation;
        appendFindingRow(checksWrap, c.status.toUpperCase() + " · " + ptsLabel, c.status, c.header, detail);
      }
    }

    renderGraderSnippet();
  }

  function applyHeaderPreset(presetKey) {
    if (!Engine || !Engine.HEADER_PRESETS[presetKey]) {
      return;
    }
    var inputEl = byId("rawHeadersInput");
    if (inputEl) {
      inputEl.value = Engine.HEADER_PRESETS[presetKey];
    }
    refreshHeaderGrader();
  }

  // --- Module 3: RFC 9116 security.txt & AI robots.txt ---
  function getDefaultExpiresIso(monthsAhead) {
    var d = new Date();
    d.setUTCMonth(d.getUTCMonth() + (monthsAhead || 6));
    d.setUTCHours(0, 0, 0, 0);
    return d.toISOString().replace(".000Z", "Z");
  }

  function refreshSecurityTxt() {
    if (!Engine) {
      return;
    }
    var res = Engine.generateSecurityTxt({
      contacts: byId("secContactsInput") ? byId("secContactsInput").value : "",
      expires: byId("secExpiresInput") ? byId("secExpiresInput").value : "",
      encryption: byId("secEncryptionInput") ? byId("secEncryptionInput").value : "",
      acknowledgments: byId("secAckInput") ? byId("secAckInput").value : "",
      preferredLanguages: byId("secLangInput") ? byId("secLangInput").value : "",
      canonical: byId("secCanonicalInput") ? byId("secCanonicalInput").value : "",
      policy: byId("secPolicyInput") ? byId("secPolicyInput").value : "",
      hiring: byId("secHiringInput") ? byId("secHiringInput").value : "",
      csaf: byId("secCsafInput") ? byId("secCsafInput").value : ""
    });
    state.lastSecTxtResult = res;

    var outEl = byId("secTxtOutputArea");
    if (outEl) {
      outEl.value = res.text;
    }

    var statusPill = byId("secTxtStatusPill");
    if (statusPill) {
      if (res.valid && res.warnings.length === 0) {
        statusPill.textContent = "RFC 9116 Valid";
        statusPill.className = "pill pill-success";
      } else if (res.valid) {
        statusPill.textContent = "Valid (" + res.warnings.length + " warning)";
        statusPill.className = "pill pill-warn";
      } else {
        statusPill.textContent = res.errors.length + " RFC Error(s)";
        statusPill.className = "pill pill-danger";
      }
    }

    var notesWrap = byId("secTxtNotes");
    if (notesWrap) {
      clearChildren(notesWrap);
      res.errors.forEach(function (err) {
        appendFindingRow(notesWrap, "ERROR", "fail", "RFC 9116 Validation Error", err);
      });
      res.warnings.forEach(function (warn) {
        appendFindingRow(notesWrap, "WARN", "warn", "RFC 9116 Recommendation", warn);
      });
      if (res.errors.length === 0 && res.warnings.length === 0) {
        appendFindingRow(notesWrap, "PASS", "pass", "RFC 9116 Ready", "Publish at https://your-domain/.well-known/security.txt with Content-Type: text/plain; charset=utf-8.");
      }
    }
  }

  function renderBotMatrix() {
    if (!Engine) {
      return;
    }
    var container = byId("aiBotsMatrix");
    if (!container) {
      return;
    }
    clearChildren(container);

    Engine.AI_BOT_CATALOG.forEach(function (bot) {
      if (!state.botDecisions[bot.id]) {
        state.botDecisions[bot.id] = bot.category === "search" ? "allow" : "disallow";
      }
      var row = document.createElement("div");
      row.className = "bot-item";

      var info = document.createElement("div");
      var nameEl = document.createElement("strong");
      nameEl.textContent = bot.id + " ";
      var catPill = document.createElement("span");
      catPill.className = bot.category === "search" ? "pill pill-info" : "pill pill-warn";
      catPill.textContent = bot.category === "search" ? "Search" : "Training";
      var descEl = document.createElement("div");
      descEl.className = "muted-small";
      descEl.textContent = bot.description;
      info.appendChild(nameEl);
      info.appendChild(catPill);
      info.appendChild(descEl);

      var select = document.createElement("select");
      select.className = "select-input";
      select.setAttribute("aria-label", bot.id + " policy");
      var optAllow = document.createElement("option");
      optAllow.value = "allow";
      optAllow.textContent = "Allow";
      var optBlock = document.createElement("option");
      optBlock.value = "disallow";
      optBlock.textContent = "Disallow";
      select.appendChild(optAllow);
      select.appendChild(optBlock);
      select.value = state.botDecisions[bot.id];
      select.addEventListener("change", function () {
        state.botDecisions[bot.id] = select.value;
        refreshRobotsTxt();
      });

      row.appendChild(info);
      row.appendChild(select);
      container.appendChild(row);
    });
  }

  function applyRobotsPreset(mode) {
    if (!Engine) {
      return;
    }
    Engine.AI_BOT_CATALOG.forEach(function (bot) {
      if (mode === "open_all") {
        state.botDecisions[bot.id] = "allow";
      } else if (mode === "strict_block_all") {
        state.botDecisions[bot.id] = "disallow";
      } else {
        state.botDecisions[bot.id] = bot.category === "search" ? "allow" : "disallow";
      }
    });
    renderBotMatrix();
    refreshRobotsTxt();
  }

  function refreshRobotsTxt() {
    if (!Engine) {
      return;
    }
    var res = Engine.generateAiRobotsTxt({
      botPolicies: state.botDecisions,
      sitemapUrl: byId("robotsSitemapInput") ? byId("robotsSitemapInput").value : "",
      llmsTxtUrl: byId("robotsLlmsInput") ? byId("robotsLlmsInput").value : "",
      sensitivePaths: byId("robotsSensitiveInput") ? byId("robotsSensitiveInput").value : "",
      wildcardAllow: byId("robotsWildcardAllow") ? Boolean(byId("robotsWildcardAllow").checked) : true,
      crawlDelay: byId("robotsCrawlDelayInput") ? byId("robotsCrawlDelayInput").value : ""
    });
    state.lastRobotsResult = res;

    var outEl = byId("robotsOutputArea");
    if (outEl) {
      outEl.value = res.text;
    }
    var statsPill = byId("robotsSummaryPill");
    if (statsPill) {
      statsPill.textContent = res.allowedCount + " Allowed · " + res.blockedCount + " Blocked";
    }
  }

  function bindEvents() {
    var modeMap = {
      modeTabCsp: "csp",
      modeTabGrader: "grader",
      modeTabPolicies: "policies"
    };
    Object.keys(modeMap).forEach(function (btnId) {
      var btn = byId(btnId);
      if (btn) {
        btn.addEventListener("click", function () {
          switchMode(modeMap[btnId]);
        });
      }
    });

    // CSP Builder bindings
    var cspPresetButtons = {
      cspPresetStrictBtn: "strict_zero_upload",
      cspPresetSpaBtn: "modern_spa_api",
      cspPresetStripeBtn: "saas_stripe",
      cspPresetReportBtn: "legacy_audit_report_only"
    };
    Object.keys(cspPresetButtons).forEach(function (btnId) {
      var btn = byId(btnId);
      if (btn) {
        btn.addEventListener("click", function () {
          applyCspPreset(cspPresetButtons[btnId]);
        });
      }
    });

    Object.keys(DIRECTIVE_INPUT_IDS).forEach(function (dirName) {
      var el = byId(DIRECTIVE_INPUT_IDS[dirName]);
      if (el) {
        el.addEventListener("input", refreshCspBuilder);
      }
    });

    ["cspUpgradeInsecure", "cspReportOnlyCheckbox"].forEach(function (id) {
      var el = byId(id);
      if (el) {
        el.addEventListener("change", refreshCspBuilder);
      }
    });

    var importCspBtn = byId("cspImportRawBtn");
    if (importCspBtn) {
      importCspBtn.addEventListener("click", importRawCspString);
    }

    var cspOutBtns = {
      cspOutRawBtn: "raw",
      cspOutMetaBtn: "html_meta",
      cspOutNginxBtn: "nginx",
      cspOutCloudflareBtn: "cloudflare",
      cspOutVercelBtn: "vercel",
      cspOutApacheBtn: "apache"
    };
    Object.keys(cspOutBtns).forEach(function (btnId) {
      var btn = byId(btnId);
      if (btn) {
        btn.addEventListener("click", function () {
          state.cspOutputTarget = cspOutBtns[btnId];
          renderCspSnippet();
        });
      }
    });

    var copyCspBtn = byId("cspCopyOutputBtn");
    if (copyCspBtn) {
      copyCspBtn.addEventListener("click", function () {
        var out = byId("cspOutputArea");
        copyText(out ? out.value : "", "CSP config");
      });
    }

    var dlCspBtn = byId("cspDownloadOutputBtn");
    if (dlCspBtn) {
      dlCspBtn.addEventListener("click", function () {
        var out = byId("cspOutputArea");
        var fnameMap = {
          raw: "csp-header.txt",
          html_meta: "csp-meta.html",
          nginx: "nginx-csp.conf",
          cloudflare: "_headers",
          vercel: "vercel.json",
          apache: "htaccess-csp.conf"
        };
        downloadFile(out ? out.value : "", fnameMap[state.cspOutputTarget] || "csp.txt", "text/plain;charset=utf-8");
      });
    }

    // Header Grader bindings
    var graderPresetBtns = {
      graderPresetAPlusBtn: "hardened_aplus",
      graderPresetSaasBtn: "standard_saas",
      graderPresetWeakBtn: "weak_legacy"
    };
    Object.keys(graderPresetBtns).forEach(function (btnId) {
      var btn = byId(btnId);
      if (btn) {
        btn.addEventListener("click", function () {
          applyHeaderPreset(graderPresetBtns[btnId]);
        });
      }
    });

    var rawHeadersEl = byId("rawHeadersInput");
    if (rawHeadersEl) {
      rawHeadersEl.addEventListener("input", refreshHeaderGrader);
    }
    var runGradeBtn = byId("graderRunBtn");
    if (runGradeBtn) {
      runGradeBtn.addEventListener("click", refreshHeaderGrader);
    }
    var headersFileEl = byId("headersFileInput");
    if (headersFileEl) {
      headersFileEl.addEventListener("change", function () {
        var file = headersFileEl.files && headersFileEl.files[0];
        if (!file || typeof FileReader === "undefined") {
          return;
        }
        var reader = new FileReader();
        reader.onload = function () {
          if (rawHeadersEl) {
            rawHeadersEl.value = String(reader.result || "");
            refreshHeaderGrader();
            showToast("Loaded " + file.name + " locally.");
          }
        };
        reader.readAsText(file);
      });
    }

    var graderFixBtns = {
      graderFixNginxBtn: "nginx",
      graderFixCloudflareBtn: "cloudflare",
      graderFixVercelBtn: "vercel",
      graderFixApacheBtn: "apache"
    };
    Object.keys(graderFixBtns).forEach(function (btnId) {
      var btn = byId(btnId);
      if (btn) {
        btn.addEventListener("click", function () {
          state.graderSnippetTarget = graderFixBtns[btnId];
          renderGraderSnippet();
        });
      }
    });

    var copyFixBtn = byId("graderCopyFixBtn");
    if (copyFixBtn) {
      copyFixBtn.addEventListener("click", function () {
        var out = byId("graderFixOutputArea");
        copyText(out ? out.value : "", "Remediation config");
      });
    }

    var dlFixBtn = byId("graderDownloadFixBtn");
    if (dlFixBtn) {
      dlFixBtn.addEventListener("click", function () {
        var out = byId("graderFixOutputArea");
        var fnameMap = {
          nginx: "security-headers-nginx.conf",
          cloudflare: "_headers",
          vercel: "vercel.json",
          apache: "security-headers.htaccess"
        };
        downloadFile(out ? out.value : "", fnameMap[state.graderSnippetTarget] || "headers.conf", "text/plain;charset=utf-8");
      });
    }

    // security.txt & AI robots.txt bindings
    [
      "secContactsInput",
      "secExpiresInput",
      "secEncryptionInput",
      "secAckInput",
      "secLangInput",
      "secCanonicalInput",
      "secPolicyInput",
      "secHiringInput",
      "secCsafInput"
    ].forEach(function (id) {
      var el = byId(id);
      if (el) {
        el.addEventListener("input", refreshSecurityTxt);
      }
    });

    var exp6mBtn = byId("secExpires6mBtn");
    if (exp6mBtn) {
      exp6mBtn.addEventListener("click", function () {
        var el = byId("secExpiresInput");
        if (el) {
          el.value = getDefaultExpiresIso(6);
          refreshSecurityTxt();
        }
      });
    }
    var exp1yBtn = byId("secExpires1yBtn");
    if (exp1yBtn) {
      exp1yBtn.addEventListener("click", function () {
        var el = byId("secExpiresInput");
        if (el) {
          el.value = getDefaultExpiresIso(11);
          refreshSecurityTxt();
        }
      });
    }

    var copySecBtn = byId("secCopyBtn");
    if (copySecBtn) {
      copySecBtn.addEventListener("click", function () {
        var out = byId("secTxtOutputArea");
        copyText(out ? out.value : "", "security.txt");
      });
    }
    var dlSecBtn = byId("secDownloadBtn");
    if (dlSecBtn) {
      dlSecBtn.addEventListener("click", function () {
        var out = byId("secTxtOutputArea");
        downloadFile(out ? out.value : "", "security.txt", "text/plain;charset=utf-8");
      });
    }

    var robotsPresetSearch = byId("robotsPresetSearchOnlyBtn");
    if (robotsPresetSearch) {
      robotsPresetSearch.addEventListener("click", function () { applyRobotsPreset("search_only"); });
    }
    var robotsPresetOpen = byId("robotsPresetOpenAllBtn");
    if (robotsPresetOpen) {
      robotsPresetOpen.addEventListener("click", function () { applyRobotsPreset("open_all"); });
    }
    var robotsPresetStrict = byId("robotsPresetStrictBtn");
    if (robotsPresetStrict) {
      robotsPresetStrict.addEventListener("click", function () { applyRobotsPreset("strict_block_all"); });
    }

    ["robotsSitemapInput", "robotsLlmsInput", "robotsSensitiveInput", "robotsCrawlDelayInput"].forEach(function (id) {
      var el = byId(id);
      if (el) {
        el.addEventListener("input", refreshRobotsTxt);
      }
    });
    var wcEl = byId("robotsWildcardAllow");
    if (wcEl) {
      wcEl.addEventListener("change", refreshRobotsTxt);
    }

    var copyRobotsBtn = byId("robotsCopyBtn");
    if (copyRobotsBtn) {
      copyRobotsBtn.addEventListener("click", function () {
        var out = byId("robotsOutputArea");
        copyText(out ? out.value : "", "robots.txt");
      });
    }
    var dlRobotsBtn = byId("robotsDownloadBtn");
    if (dlRobotsBtn) {
      dlRobotsBtn.addEventListener("click", function () {
        var out = byId("robotsOutputArea");
        downloadFile(out ? out.value : "", "robots.txt", "text/plain;charset=utf-8");
      });
    }
  }

  function init() {
    initTheme();
    bindEvents();

    var expEl = byId("secExpiresInput");
    if (expEl && !expEl.value) {
      expEl.value = getDefaultExpiresIso(6);
    }

    applyCspPreset("strict_zero_upload");
    applyHeaderPreset("standard_saas");
    refreshSecurityTxt();
    applyRobotsPreset("search_only");

    var wb = byId("securityWorkbench");
    var defaultTab = wb ? wb.getAttribute("data-default-tab") : "csp";
    if (defaultTab === "grader" || defaultTab === "policies" || defaultTab === "csp") {
      switchMode(defaultTab);
    } else {
      switchMode("csp");
    }
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", init);
    } else {
      init();
    }
  }
})();
