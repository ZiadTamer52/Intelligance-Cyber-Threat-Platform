// ════════════════════════════════════════════════════════════════
// main.js — Shared utilities for all pages
// ════════════════════════════════════════════════════════════════

// ── Clock ─────────────────────────────────────────────────────
function updateClock() {
  const el = document.getElementById('timeDisplay');
  if (!el) return;
  const now = new Date();
  el.textContent = now.toUTCString().replace('GMT', 'UTC');
}
setInterval(updateClock, 1000);
updateClock();

// ── DB Status Check ───────────────────────────────────────────
async function checkDbStatus() {
  const el = document.getElementById('dbStatus');
  if (!el) return;
  try {
    const res = await fetch('/api/health');
    const data = await res.json();
    const dot  = el.querySelector('.dot');
    const text = el.querySelector('.status-text');
    if (data.status === 'ok') {
      dot.classList.remove('offline');
      text.textContent = `${formatNum(data.threats)} threats`;
    } else {
      dot.classList.add('offline');
      text.textContent = 'Degraded';
    }
  } catch {
    const dot  = el.querySelector('.dot');
    const text = el.querySelector('.status-text');
    dot.classList.add('offline');
    text.textContent = 'Offline';
  }
}
checkDbStatus();
setInterval(checkDbStatus, 30000);

// ── Toast Notifications ───────────────────────────────────────
function showToast(msg, type = 'info', duration = 3000) {
  const toast = document.getElementById('toast');
  if (!toast) return;
  toast.textContent = msg;
  toast.className   = `toast show ${type}`;
  setTimeout(() => { toast.className = 'toast'; }, duration);
}

// ── Trigger Collection ────────────────────────────────────────
async function triggerCollection() {
  const btn = document.getElementById('collectBtn') ||
              document.querySelector('.collect-btn');
  if (btn) { btn.disabled = true; btn.textContent = '⟳ Running...'; }
  showToast('Collection started...', 'info');
  try {
    const res = await fetch('/api/collect', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({})
    });
    const data = await res.json();
    if (data.status === 'ok') {
      showToast('✓ Collection running in background', 'success');
    } else if (data.status === 'busy') {
      showToast('Collection already running', 'info');
    } else {
      showToast('Collection failed', 'error');
    }
  } catch (e) {
    showToast('Could not connect to server', 'error');
  } finally {
    setTimeout(() => {
      if (btn) { btn.disabled = false; btn.textContent = '↻ Collect Now'; }
    }, 5000);
  }
}

// ── Helpers ───────────────────────────────────────────────────
function formatNum(n) {
  if (n === undefined || n === null) return '—';
  return n.toLocaleString();
}

function formatDate(iso) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleDateString('en-GB', {
      day:'2-digit', month:'short', year:'2-digit'
    });
  } catch { return iso.slice(0, 10); }
}

function getIndicator(t) {
  return t.ip || t.domain || t.url || t.hash || '—';
}

function severityBadge(sev) {
  const s = (sev || 'low').toLowerCase();
  return `<span class="severity-badge sev-${s}">${s.toUpperCase()}</span>`;
}

function typeBadge(type) {
  const t = (type || 'unknown').toLowerCase();
  return `<span class="type-badge type-${t}">${t}</span>`;
}

function confidenceBar(val) {
  const pct = val || 0;
  const color = pct >= 90 ? '#ef4444' : pct >= 75 ? '#f97316' : '#eab308';
  return `<span style="font-family:var(--font-mono);font-size:11px;color:${color}">${pct}%</span>`;
}
