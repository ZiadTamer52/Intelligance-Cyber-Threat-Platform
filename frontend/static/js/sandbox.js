// ════════════════════════════════════════════════════════════════
// sandbox.js — Sandbox page logic (Hybrid Analysis integration)
// ════════════════════════════════════════════════════════════════

document.addEventListener('DOMContentLoaded', checkSandboxStatus);

async function checkSandboxStatus() {
  const badge = document.getElementById('sandboxConfigBadge');
  const body  = document.getElementById('sandboxStatusBody');
  if (!badge) return;

  try {
    const res = await fetch('/api/sandbox/status');
    const data = await res.json();
    if (data.configured) {
      badge.textContent = 'Connected';
      badge.style.color = 'var(--green)';
      body.innerHTML = '✓ HYBRID_ANALYSIS_API_KEY detected — you can look up hashes and detonate URLs below.';
    } else {
      badge.textContent = 'No API key set';
      badge.style.color = 'var(--orange)';
      body.innerHTML = '⚠ No API key configured yet. See "How To Use This Page" below to add one — the lookups will return an error until then.';
    }
  } catch (e) {
    badge.textContent = 'Unavailable';
    badge.style.color = 'var(--red)';
    body.innerHTML = '✕ Could not reach the server to check sandbox status.';
  }
}

function setSandboxHashExample(hash) {
  document.getElementById('sandboxHashInput').value = hash;
  runSandboxHashLookup();
}

async function runSandboxHashLookup() {
  const hash = document.getElementById('sandboxHashInput')?.value.trim();
  if (!hash) return;
  const resultEl = document.getElementById('sandboxHashResult');
  resultEl.innerHTML = `<div class="loading-row">⟳ Querying Hybrid Analysis...</div>`;

  try {
    const res  = await fetch(`/api/sandbox/hash?hash=${encodeURIComponent(hash)}`);
    const data = await res.json();

    if (data.status === 'error') {
      resultEl.innerHTML = `<div class="verdict-banner verdict-malicious" style="position:static;">✕ ${data.message}</div>`;
      return;
    }
    if (data.status === 'not_found' || !data.reports?.length) {
      resultEl.innerHTML = `<div class="verdict-banner verdict-clean" style="position:static;">No existing sandbox report found for this hash.</div>`;
      return;
    }

    resultEl.innerHTML = data.reports.map(r => `
      <div class="card" style="margin-top:10px;padding:14px;">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <strong style="color:${r.verdict === 'malicious' ? 'var(--red)' : r.verdict === 'suspicious' ? 'var(--orange)' : 'var(--green)'}">
            ${r.verdict.toUpperCase()}
          </strong>
          <span style="color:var(--text-muted);font-size:11px">Threat score: ${r.threat_score ?? '—'}/100</span>
        </div>
        <div style="color:var(--text-secondary);font-size:12px;margin-top:6px;">
          ${r.vx_family ? `Family: <strong>${r.vx_family}</strong> · ` : ''}
          Env: ${r.environment || '—'} · AV detections: ${r.av_detect ?? '—'}%
        </div>
        <div style="margin-top:6px;">
          <a href="${r.report_url}" target="_blank" rel="noopener" style="color:var(--accent);font-size:12px;">View full report ↗</a>
        </div>
      </div>
    `).join('');
  } catch (e) {
    resultEl.innerHTML = `<div class="verdict-banner verdict-malicious" style="position:static;">✕ Could not reach server</div>`;
  }
}

async function runSandboxUrlSubmit() {
  const url = document.getElementById('sandboxUrlInput')?.value.trim();
  if (!url) return;
  const resultEl = document.getElementById('sandboxUrlResult');
  resultEl.innerHTML = `<div class="loading-row">⟳ Submitting to sandbox for detonation...</div>`;

  try {
    const res  = await fetch('/api/sandbox/submit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    });
    const data = await res.json();

    if (data.status !== 'ok') {
      resultEl.innerHTML = `<div class="verdict-banner verdict-malicious" style="position:static;">✕ ${data.message}</div>`;
      return;
    }

    resultEl.innerHTML = `<div class="loading-row">⟳ Job ${data.job_id} submitted — waiting for detonation result...</div>`;
    pollSandboxJob(data.job_id);
  } catch (e) {
    resultEl.innerHTML = `<div class="verdict-banner verdict-malicious" style="position:static;">✕ Could not reach server</div>`;
  }
}

async function pollSandboxJob(jobId, attempt = 0) {
  const resultEl = document.getElementById('sandboxUrlResult');
  if (attempt > 15) {
    resultEl.innerHTML = `<div class="verdict-banner verdict-malicious" style="position:static;">Timed out waiting for sandbox result. Check back later on Hybrid Analysis.</div>`;
    return;
  }

  try {
    const res  = await fetch(`/api/sandbox/result/${jobId}`);
    const data = await res.json();

    if (data.status !== 'ok') {
      resultEl.innerHTML = `<div class="verdict-banner verdict-malicious" style="position:static;">✕ ${data.message}</div>`;
      return;
    }

    if (data.state === 'IN_PROGRESS') {
      resultEl.innerHTML = `<div class="loading-row">⟳ Still detonating (attempt ${attempt + 1}/15)...</div>`;
      setTimeout(() => pollSandboxJob(jobId, attempt + 1), 5000);
      return;
    }

    resultEl.innerHTML = `
      <div class="card" style="margin-top:10px;padding:14px;">
        <strong style="color:${data.verdict === 'malicious' ? 'var(--red)' : 'var(--green)'}">
          ${data.verdict.toUpperCase()}
        </strong>
        <div style="color:var(--text-secondary);font-size:12px;margin-top:6px;">
          ${data.positives}/${data.total_scanners} scanners flagged this URL
        </div>
        ${data.report_url ? `<a href="${data.report_url}" target="_blank" rel="noopener" style="color:var(--accent);font-size:12px;">View full report ↗</a>` : ''}
      </div>
    `;
  } catch (e) {
    resultEl.innerHTML = `<div class="verdict-banner verdict-malicious" style="position:static;">✕ Could not reach server</div>`;
  }
}
