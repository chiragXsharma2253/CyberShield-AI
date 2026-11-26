const SESSION_KEY_STORAGE = "cybershield_session_keys";
const chatHistory = [];

function getSessionKeys() {
  try {
    return JSON.parse(sessionStorage.getItem(SESSION_KEY_STORAGE) || "{}");
  } catch {
    return {};
  }
}

function getSelectedProvider() {
  return document.getElementById("global-provider").value || "auto";
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str ?? "";
  return div.innerHTML;
}

async function apiPost(url, body) {
  const payload = {
    ...body,
    provider: getSelectedProvider(),
    api_keys: getSessionKeys(),
  };
  const resp = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await resp.json().catch(() => ({ error: "Invalid server response." }));
  if (!resp.ok) {
    throw new Error(data.error || `Request failed (${resp.status})`);
  }
  return data;
}

// --- Health & API Status ---
async function refreshHealth() {
  const dot = document.getElementById("api-status-dot");
  const text = document.getElementById("api-status-text");
  const listEl = document.getElementById("env-status-list");
  const sessionKeys = getSessionKeys();

  try {
    const resp = await fetch("/api/health");
    const data = await resp.json();
    const providers = data.providers || {};

    const aiConnected =
      providers.gemini?.configured ||
      providers.groq?.configured ||
      providers.openai?.configured ||
      Boolean(sessionKeys.gemini || sessionKeys.groq || sessionKeys.openai);

    if (aiConnected) {
      dot.className = "dot dot-ok";
      text.textContent = "API Ready";
    } else {
      dot.className = "dot dot-warn";
      text.textContent = "Add API Key";
    }

    listEl.innerHTML = Object.entries(providers)
      .map(([name, info]) => {
        const hasSession = Boolean(sessionKeys[name]);
        const active = info.configured || hasSession;
        const label = info.configured ? `ENV (${escapeHtml(info.masked)})` : hasSession ? "Session Key" : "Not Set";
        return `<div class="status-item">
          <strong>${escapeHtml(name.toUpperCase())}</strong><br/>
          <span style="color:${active ? "#86efac" : "#fbbf24"}">${label}</span>
        </div>`;
      })
      .join("");
  } catch {
    dot.className = "dot dot-err";
    text.textContent = "Server Offline";
  }
}

// --- Tabs ---
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.classList.remove("active");
      b.setAttribute("aria-selected", "false");
    });
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));

    btn.classList.add("active");
    btn.setAttribute("aria-selected", "true");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
  });
});

// --- Chat ---
const chatMessages = document.getElementById("chat-messages");
const chatForm = document.getElementById("chat-form");
const chatInput = document.getElementById("chat-input");
const chatSend = document.getElementById("chat-send");

function appendChatMessage(role, text, meta = "") {
  const wrapper = document.createElement("div");
  wrapper.className = role === "user" ? "msg msg-user" : role === "error" ? "msg msg-error" : "msg msg-ai";
  wrapper.innerHTML = `<div class="msg-meta">${escapeHtml(meta)}</div><div class="msg-body">${escapeHtml(text)}</div>`;
  chatMessages.appendChild(wrapper);
  chatMessages.scrollTop = chatMessages.scrollHeight;
}

async function sendChatMessage(message) {
  appendChatMessage("user", message, "You");
  chatInput.value = "";
  chatSend.disabled = true;
  chatSend.textContent = "Thinking...";

  try {
    const res = await apiPost("/api/chat", { message, history: chatHistory });
    chatHistory.push({ role: "user", content: message });
    chatHistory.push({ role: "assistant", content: res.reply });
    appendChatMessage("ai", res.reply, `CyberShield AI • ${res.provider} (${res.model})`);
  } catch (err) {
    appendChatMessage("error", err.message, "API Error");
  } finally {
    chatSend.disabled = false;
    chatSend.textContent = "Send";
  }
}

chatForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const msg = chatInput.value.trim();
  if (msg) sendChatMessage(msg);
});

document.querySelectorAll(".chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    chatInput.value = chip.dataset.prompt;
    chatForm.dispatchEvent(new Event("submit"));
  });
});

document.getElementById("clear-chat").addEventListener("click", () => {
  chatHistory.length = 0;
  chatMessages.innerHTML = `<div class="msg msg-ai"><div class="msg-meta">CyberShield AI</div><div class="msg-body">Conversation cleared. How can I help you stay secure?</div></div>`;
});

// --- URL Scanner ---
document.getElementById("url-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = document.getElementById("url-input").value.trim();
  const out = document.getElementById("url-result");
  out.classList.remove("hidden");
  out.innerHTML = "<p>Scanning URL...</p>";

  try {
    const data = await apiPost("/api/scan-url", { url });
    const h = data.heuristics;
    const pillClass = h.risk_score >= 60 ? "pill-danger" : h.risk_score >= 25 ? "pill-warn" : "pill-safe";
    const findingsHtml = h.findings
      .map((f) => `<li><strong>[${escapeHtml(f.severity.toUpperCase())}]</strong> ${escapeHtml(f.detail)}</li>`)
      .join("");

    let vtHtml = "<p style='color:#94a3b8;font-size:0.85rem'>VirusTotal: Optional key not configured (heuristic scan completed).</p>";
    if (data.virustotal) {
      if (data.virustotal.not_indexed) {
        vtHtml = `<p style="color:#fbbf24;font-size:0.85rem">VirusTotal: ${escapeHtml(data.virustotal.message)}</p>`;
      } else if (data.virustotal.available) {
        vtHtml = `<p style="font-size:0.88rem"><strong>VirusTotal v3:</strong> Malicious: ${data.virustotal.malicious}, Suspicious: ${data.virustotal.suspicious}, Harmless: ${data.virustotal.harmless}</p>`;
      } else {
        vtHtml = `<p style="color:#fca5a5;font-size:0.85rem">${escapeHtml(data.virustotal.error)}</p>`;
      }
    }

    const aiHtml = data.ai_analysis
      ? `<div class="ai-box"><strong>AI Verdict (${escapeHtml(data.ai_analysis.provider)}):</strong>\n${escapeHtml(data.ai_analysis.reply)}</div>`
      : data.ai_error
      ? `<div class="ai-box" style="color:#fca5a5">AI Analysis unavailable: ${escapeHtml(data.ai_error)}</div>`
      : "";

    out.innerHTML = `
      <div class="result-header">
        <div><strong>Target:</strong> <code>${escapeHtml(h.normalized_url)}</code></div>
        <span class="pill ${pillClass}">${escapeHtml(h.risk_level)} (${h.risk_score}/100)</span>
      </div>
      <ul class="finding-list">${findingsHtml}</ul>
      ${vtHtml}
      ${aiHtml}
    `;
  } catch (err) {
    out.innerHTML = `<p style="color:#fca5a5">${escapeHtml(err.message)}</p>`;
  }
});

// --- Email Analyzer ---
document.getElementById("load-sample-phish").addEventListener("click", () => {
  document.getElementById("email-input").value =
    "URGENT SECURITY ALERT: Your bank account has been suspended due to unauthorized login! " +
    "Click here immediately to verify your identity and reset your password: http://secure-bank-verify-login.xyz/auth";
});

document.getElementById("email-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const text = document.getElementById("email-input").value.trim();
  const out = document.getElementById("email-result");
  out.classList.remove("hidden");
  out.innerHTML = "<p>Analyzing message...</p>";

  try {
    const data = await apiPost("/api/analyze-email", { text });
    const h = data.heuristics;
    const pillClass = h.risk_score >= 55 ? "pill-danger" : h.risk_score >= 25 ? "pill-warn" : "pill-safe";
    const indHtml = h.indicators.length
      ? h.indicators.map((i) => `<li>${escapeHtml(i)}</li>`).join("")
      : "<li>No obvious heuristic phishing keywords detected.</li>";
    const aiHtml = data.ai_analysis
      ? `<div class="ai-box"><strong>AI Assessment (${escapeHtml(data.ai_analysis.provider)}):</strong>\n${escapeHtml(data.ai_analysis.reply)}</div>`
      : "";

    out.innerHTML = `
      <div class="result-header">
        <strong>Phishing Heuristic Result</strong>
        <span class="pill ${pillClass}">${escapeHtml(h.verdict)} (${h.risk_score}/100)</span>
      </div>
      <ul class="finding-list">${indHtml}</ul>
      ${aiHtml}
    `;
  } catch (err) {
    out.innerHTML = `<p style="color:#fca5a5">${escapeHtml(err.message)}</p>`;
  }
});

// --- Password Auditor ---
document.getElementById("toggle-pw").addEventListener("click", () => {
  const inp = document.getElementById("password-input");
  const btn = document.getElementById("toggle-pw");
  inp.type = inp.type === "password" ? "text" : "password";
  btn.textContent = inp.type === "password" ? "Show" : "Hide";
});

document.getElementById("password-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const password = document.getElementById("password-input").value;
  const out = document.getElementById("password-result");
  out.classList.remove("hidden");

  try {
    const data = await apiPost("/api/check-password", { password });
    const pillClass =
      data.strength === "Very Strong" || data.strength === "Strong"
        ? "pill-safe"
        : data.strength === "Moderate"
        ? "pill-warn"
        : "pill-danger";
    const warnHtml = data.warnings.length
      ? data.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("")
      : "<li>No structural weaknesses detected.</li>";

    out.innerHTML = `
      <div class="result-header">
        <div><strong>Entropy:</strong> ${data.entropy_bits} bits • <strong>Est. Crack Time:</strong> ${escapeHtml(data.estimated_crack_time)}</div>
        <span class="pill ${pillClass}">${escapeHtml(data.strength)}</span>
      </div>
      <ul class="finding-list">${warnHtml}</ul>
    `;
  } catch (err) {
    out.innerHTML = `<p style="color:#fca5a5">${escapeHtml(err.message)}</p>`;
  }
});

// --- IP & Log Inspector ---
document.getElementById("ip-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const ip = document.getElementById("ip-input").value.trim();
  const context = document.getElementById("ip-context").value.trim();
  const out = document.getElementById("ip-result");
  out.classList.remove("hidden");
  out.innerHTML = "<p>Inspecting IP &amp; logs...</p>";

  try {
    const data = await apiPost("/api/analyze-ip", { ip, context });
    let abuseHtml = "<p style='color:#94a3b8;font-size:0.85rem'>AbuseIPDB: Optional key not configured.</p>";
    if (data.abuseipdb) {
      if (data.abuseipdb.is_private) {
        abuseHtml = `<p style="color:#86efac">${escapeHtml(data.abuseipdb.message)}</p>`;
      } else if (data.abuseipdb.available) {
        abuseHtml = `<p><strong>AbuseIPDB:</strong> Confidence ${data.abuseipdb.abuse_confidence_score}% • Reports: ${data.abuseipdb.total_reports} • Country: ${escapeHtml(data.abuseipdb.country_code)} • ISP: ${escapeHtml(data.abuseipdb.isp)}</p>`;
      } else {
        abuseHtml = `<p style="color:#fca5a5">${escapeHtml(data.abuseipdb.error)}</p>`;
      }
    }
    const aiHtml = data.ai_analysis
      ? `<div class="ai-box"><strong>AI SOC Assessment (${escapeHtml(data.ai_analysis.provider)}):</strong>\n${escapeHtml(data.ai_analysis.reply)}</div>`
      : "";

    out.innerHTML = `
      <div class="result-header"><strong>Target IP: <code>${escapeHtml(data.ip)}</code></strong></div>
      ${abuseHtml}
      ${aiHtml}
    `;
  } catch (err) {
    out.innerHTML = `<p style="color:#fca5a5">${escapeHtml(err.message)}</p>`;
  }
});

// --- API Modal ---
const modal = document.getElementById("api-modal");
const openModal = () => {
  const keys = getSessionKeys();
  ["gemini", "groq", "openai", "virustotal", "abuseipdb"].forEach((k) => {
    document.getElementById(`key-${k}`).value = keys[k] || "";
  });
  refreshHealth();
  modal.classList.remove("hidden");
};
const closeModal = () => modal.classList.add("hidden");

document.getElementById("open-api-modal").addEventListener("click", openModal);
document.getElementById("close-api-modal").addEventListener("click", closeModal);
document.getElementById("close-api-backdrop").addEventListener("click", closeModal);

document.getElementById("session-keys-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const keys = {};
  ["gemini", "groq", "openai", "virustotal", "abuseipdb"].forEach((k) => {
    const v = document.getElementById(`key-${k}`).value.trim();
    if (v) keys[k] = v;
  });
  sessionStorage.setItem(SESSION_KEY_STORAGE, JSON.stringify(keys));
  refreshHealth();
  closeModal();
});

document.getElementById("clear-session-keys").addEventListener("click", () => {
  sessionStorage.removeItem(SESSION_KEY_STORAGE);
  ["gemini", "groq", "openai", "virustotal", "abuseipdb"].forEach((k) => {
    document.getElementById(`key-${k}`).value = "";
  });
  refreshHealth();
});

document.getElementById("test-all-keys").addEventListener("click", async () => {
  const resultsEl = document.getElementById("key-test-results");
  resultsEl.classList.remove("hidden");
  resultsEl.innerHTML = "Testing configured API keys...";

  const tempKeys = {};
  ["gemini", "groq", "openai", "virustotal", "abuseipdb"].forEach((k) => {
    const v = document.getElementById(`key-${k}`).value.trim();
    if (v) tempKeys[k] = v;
  });

  try {
    const resp = await fetch("/api/test-keys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider: "all", api_keys: tempKeys }),
    });
    const data = await resp.json();
    resultsEl.innerHTML = Object.entries(data.results || {})
      .map(([name, res]) => {
        const color = res.ok ? "#86efac" : res.configured ? "#fca5a5" : "#94a3b8";
        return `<div><strong>${escapeHtml(name.toUpperCase())}:</strong> <span style="color:${color}">${escapeHtml(res.message)}</span></div>`;
      })
      .join("");
  } catch (err) {
    resultsEl.innerHTML = `<span style="color:#fca5a5">${escapeHtml(err.message)}</span>`;
  }
});

refreshHealth();
