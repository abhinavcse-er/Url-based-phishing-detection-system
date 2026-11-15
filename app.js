(() => {
  "use strict";
  const form = document.getElementById("scanForm");
  const input = document.getElementById("urlInput");
  const button = document.getElementById("scanBtn");
  const result = document.getElementById("result");
  const hint = document.getElementById("hint");
  const API_BASE = String(window.PHISHING_API_BASE || "").replace(/\/$/, "");
  document.getElementById("year").textContent = new Date().getFullYear();

  function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  }
  function showError(message) {
    result.className = "result error";
    result.innerHTML = '<div class="result-top"><h3>Could not complete scan</h3><span class="verdict">ERROR</span></div><p class="result-summary">' + escapeHTML(message) + '</p>';
  }
  function normalizeVerdict(label) {
    const value = String(label || "").toLowerCase();
    if (value.includes("phish") || value === "malicious" || value === "high risk") return "phishing";
    if (value.includes("suspicious") || value.includes("medium")) return "suspicious";
    return "safe";
  }
  function renderResult(data) {
    const verdict = data && data.verdict ? data.verdict : {};
    const details = data && data.details ? data.details : {};
    const features = details.features || {};
    const score = Math.max(0, Math.min(100, Number(verdict.risk_score) || 0));
    const kind = normalizeVerdict(verdict.label);
    const labels = {safe:"LOW RISK SIGNALS", suspicious:"SUSPICIOUS", phishing:"HIGH RISK"};
    const summary = {safe:"No major warning signs were found by these checks. This does not guarantee the site is safe.",suspicious:"Some URL characteristics look unusual. Verify the domain independently before interacting.",phishing:"Several warning signs were detected. Avoid entering credentials or payment information."};
    const ml = data && data.ml_result ? data.ml_result : null;
    const mlHTML = data && data.ml_status === "used" && ml
      ? '<div class="ml-result"><strong>Experimental ML pattern signal</strong><span>' + escapeHTML(ml.ml_label_text || "Pattern classification unavailable") + '</span>' +
        '<small class="ml-note">This experimental signal is not a real-world probability or a definitive safety verdict. It does not replace the heuristic assessment.</small></div>'
      : data && data.ml_status === "disabled"
        ? '<div class="ml-result"><strong>ML model assessment — not enabled</strong><small>Temporarily disabled after external testing. V4 failed the independent PhreshPhish test: 93.06% false-positive rate on the strict cohort (release limit 1%) and 0.506 ROC-AUC. Live scans use explainable URL heuristics only. <a href="./phreshphish-external-validation-report.json" target="_blank" rel="noopener noreferrer">Read the external report</a>.</small></div>'
        : '<div class="ml-result"><strong>ML model assessment</strong><small>Unavailable for this scan.</small></div>';
    const reasons = Array.isArray(verdict.reasons) ? verdict.reasons : [];
    const reasonHTML = reasons.length ? reasons.map(item => '<li>' + escapeHTML(item.reason || "Risk indicator") + ' (+' + escapeHTML(item.points ?? 0) + ')</li>').join("") : "<li>No configured warning indicators were triggered.</li>";
    result.className = "result " + kind;
    result.innerHTML = '<div class="result-top"><h3>Scan assessment</h3><span class="verdict">' + labels[kind] + '</span></div>' +
      '<div class="score-line"><span>Heuristic risk score</span><strong>' + score + '/100</strong></div><div class="meter"><span style="width:' + score + '%"></span></div>' +
      '<p class="result-summary">' + summary[kind] + '</p><h4>Signals found</h4><ul class="reason-list">' + reasonHTML + '</ul>' + mlHTML +
      '<p class="result-url">Analyzed: ' + escapeHTML(details.parsed_url || input.value.trim()) + (features.uses_https === false ? ' · HTTP (not HTTPS)' : '') + '</p>';
  }
  // Render Free may need about a minute to start after 15 minutes of inactivity.
  // Check the lightweight API health endpoint before submitting the user's scan.
  const HEALTH_TIMEOUT_MS = 12000;
  const STARTUP_TIMEOUT_MS = 100000;
  const HEALTH_RETRY_DELAY_MS = 2500;
  const SCAN_TIMEOUT_MS = 30000;

  const delay = ms => new Promise(resolve => window.setTimeout(resolve, ms));

  async function checkBackendHealth() {
    const controller = new AbortController();
    const timeoutId = window.setTimeout(() => controller.abort(), HEALTH_TIMEOUT_MS);

    try {
      const response = await fetch(API_BASE + "/health", {
        method: "GET",
        headers: { "Accept": "application/json" },
        cache: "no-store",
        signal: controller.signal
      });

      if (response.status === 404) {
        const error = new Error("The backend /health endpoint was not found. Deploy the latest PhishGuard backend.");
        error.code = "HEALTH_ENDPOINT_MISSING";
        throw error;
      }

      if (!response.ok) return false;

      const health = await response.json().catch(() => null);
      return Boolean(health && health.status === "healthy");
    } finally {
      window.clearTimeout(timeoutId);
    }
  }

  function showStartupProgress(elapsedSeconds, attempt) {
    result.className = "result";
    result.innerHTML = '<p class="result-summary"></p>';
    const summary = result.querySelector(".result-summary");

    if (summary) {
      summary.textContent = elapsedSeconds === 0
        ? "Connecting to the PhishGuard server..."
        : "Render Free is starting the server. Waiting for it to become ready (" +
          elapsedSeconds + "s). Keep this page open; your URL has not been submitted yet.";
    }

    hint.textContent = "Checking backend availability · attempt " + attempt;
    button.querySelector("span").textContent = "Waking server...";
  }

  async function waitForBackend() {
    const startedAt = Date.now();
    let attempt = 0;

    while (Date.now() - startedAt < STARTUP_TIMEOUT_MS) {
      attempt += 1;
      showStartupProgress(Math.floor((Date.now() - startedAt) / 1000), attempt);

      try {
        const healthy = await checkBackendHealth();
        if (healthy) return;
      } catch (error) {
        if (error && error.code === "HEALTH_ENDPOINT_MISSING") throw error;
        // A timeout, temporary Render response, or network error can happen
        // while the free instance is starting. Retry within the overall limit.
      }

      const remaining = STARTUP_TIMEOUT_MS - (Date.now() - startedAt);
      if (remaining > 0) await delay(Math.min(HEALTH_RETRY_DELAY_MS, remaining));
    }

    throw new Error(
      "The PhishGuard server did not become ready within 100 seconds. " +
      "Your URL was not submitted. Please try again or check the Render service."
    );
  }

  async function scan(event) {
    event.preventDefault();

    const url = input.value.trim();
    if (!url) { hint.textContent = "Please enter a URL to scan."; input.focus(); return; }
    if (url.length > 2048) { showError("The URL is too long. Please use a shorter URL."); return; }
    if (!API_BASE) { showError("The API endpoint has not been configured yet. Deploy the FastAPI backend and set PHISHING_API_BASE in api-config.js."); return; }

    button.disabled = true;
    button.querySelector("span").textContent = "Connecting...";
    result.className = "result";
    result.innerHTML = '<p class="result-summary">Connecting to PhishGuard...</p>';

    let scanTimeoutId;

    try {
      // This first request wakes a sleeping Render instance. We wait for
      // /health to report ready before sending the scan POST.
      await waitForBackend();

      hint.textContent = "PhishGuard is ready. Analyzing your URL...";
      button.querySelector("span").textContent = "Analyzing...";
      result.className = "result";
      result.innerHTML = '<p class="result-summary">Server ready. Analyzing URL patterns...</p>';

      const controller = new AbortController();
      scanTimeoutId = window.setTimeout(() => controller.abort(), SCAN_TIMEOUT_MS);

      const response = await fetch(API_BASE + "/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify({ url }),
        signal: controller.signal
      });

      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || "The API returned HTTP " + response.status + ".");
      if (!data.verdict || !data.details) throw new Error("Unexpected response from the scan API.");

      renderResult(data);
      hint.textContent = "Scan complete.";
    } catch (error) {
      if (error && error.code === "HEALTH_ENDPOINT_MISSING") {
        showError(error.message);
      } else if (error && error.name === "AbortError") {
        showError("The scan request timed out after the server became ready. Please try again.");
      } else {
        showError(error && error.message
          ? error.message
          : "Network error. Check the backend URL and CORS settings.");
      }
    } finally {
      if (scanTimeoutId !== undefined) window.clearTimeout(scanTimeoutId);
      button.disabled = false;
      button.querySelector("span").textContent = "Analyze URL";
    }
  }

  form.addEventListener("submit", scan);
  document.querySelectorAll("[data-example]").forEach(btn => btn.addEventListener("click", () => {
    input.value = btn.dataset.example;
    input.focus();
  }));
})();
