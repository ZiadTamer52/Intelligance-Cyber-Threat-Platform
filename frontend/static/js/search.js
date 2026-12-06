// ════════════════════════════════════════════════════════════════
// search.js — IOC Search page logic
// ════════════════════════════════════════════════════════════════

const searchHistory = [];
let lastQuery = '';

// Escape anything that came from feeds or users before it touches innerHTML.
function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

async function runSearch() {
  const query = document.getElementById('iocInput')?.value.trim();
  if (!query) return;

  lastQuery = query;
  if (!searchHistory.includes(query)) {
    searchHistory.unshift(query);
    if (searchHistory.length > 10) searchHistory.pop();
  }
  renderHistory();

  document.getElementById('searchGuide').classList.add('hidden');
  document.getElementById('searchResults').classList.add('hidden');
  document.getElementById('verdictBanner').className = 'verdict-banner hidden';
  resetAIPanel();

  const btn = document.querySelector('.search-submit');
  if (btn) { btn.textContent = '⟳'; btn.disabled = true; }

  try {
    const res  = await fetch(`/api/search?q=${encodeURIComponent(query)}`);
    const data = await res.json();

    if (data.status === 'ok') {
      renderVerdict(query, data);
      renderResults(data);
      showAIPanel();
    } else {
      showToast('Search failed: ' + data.message, 'error');
    }
  } catch (e) {
    showToast('Could not reach server', 'error');
  } finally {
    if (btn) { btn.textContent = 'SCAN'; btn.disabled = false; }
  }
}

function renderVerdict(query, data) {
  const el = document.getElementById('verdictBanner');
  if (data.verdict === 'malicious') {
    el.className = 'verdict-banner verdict-malicious';
    el.textContent = `⚠ MALICIOUS — "${query}" found in ${data.count} threat record${data.count !== 1 ? 's' : ''}`;
  } else {
    el.className = 'verdict-banner verdict-clean';
    el.textContent = `✓ CLEAN — "${query}" not found in threat database`;
  }
}

function renderResults(data) {
  const resultsEl = document.getElementById('searchResults');
  const title     = document.getElementById('resultTitle');
  const countEl   = document.getElementById('resultCount');
  const tbody     = document.getElementById('searchResultsBody');

  title.textContent   = `Results for "${data.query}"`;
  countEl.textContent = `${data.count} match${data.count !== 1 ? 'es' : ''}`;

  if (!data.results.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="loading-row" style="color:var(--green)">
      ✓ No threat records found — indicator appears clean
    </td></tr>`;
  } else {
    tbody.innerHTML = data.results.map(t => `
      <tr>
        <td class="indicator-cell">${getIndicator(t)}</td>
        <td>${typeBadge(t.threat_type)}</td>
        <td style="color:var(--text-muted);font-size:11px">${escapeHtml((t.description || '—').slice(0, 60))}</td>
        <td style="color:var(--text-muted)">${escapeHtml(t.source || '—')}</td>
        <td>${severityBadge(t.severity)}</td>
        <td>${confidenceBar(t.confidence)}</td>
        <td style="color:var(--text-muted)">${formatDate(t.timestamp || t.first_seen)}</td>
      </tr>
    `).join('');
  }

  resultsEl.classList.remove('hidden');
}

function renderHistory() {
  const el = document.getElementById('searchHistory');
  const list = document.getElementById('historyList');
  if (!el || !list) return;

  if (searchHistory.length) {
    el.classList.remove('hidden');
    list.innerHTML = '';
    searchHistory.forEach(q => {
      const span = document.createElement('span');
      span.className = 'history-item';
      span.textContent = '⌕ ' + q;
      span.addEventListener('click', () => {
        document.getElementById('iocInput').value = q;
        runSearch();
      });
      list.appendChild(span);
    });
  }
}

function setExample(val) {
  document.getElementById('iocInput').value = val;
  runSearch();
}

// ── AI analyst panel ────────────────────────────────────────────────

async function initAIStatus() {
  const badge = document.getElementById('aiModel');
  try {
    const res  = await fetch('/api/ai/status');
    const data = await res.json();
    badge.textContent = data.enabled ? data.model : 'AI off';
    document.getElementById('aiExplainBtn').disabled = !data.enabled;
    document.getElementById('askBtn').disabled = !data.enabled;
    document.getElementById('askStatus').textContent = data.enabled ? data.model : 'AI off';
  } catch (e) {
    badge.textContent = 'offline';
  }
}

function showAIPanel() {
  document.getElementById('aiPanel').classList.remove('hidden');
}

function resetAIPanel() {
  document.getElementById('aiPanel').classList.add('hidden');
  document.getElementById('aiOutput').textContent = '';
}

async function aiCall(path, body, buttonId) {
  const out = document.getElementById('aiOutput');
  const btn = document.getElementById(buttonId);
  out.textContent = 'Analysing…';
  btn.disabled = true;
  try {
    const res  = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (data.status !== 'ok') {
      out.textContent = data.message || 'AI request failed.';
      return;
    }
    out.textContent = formatAIResult(data.data);
  } catch (e) {
    out.textContent = 'Could not reach the server.';
  } finally {
    btn.disabled = false;
  }
}

// Model output is rendered as plain text only (textContent), never as HTML.
function formatAIResult(d) {
  const lines = [];
  if (d.summary)    lines.push(d.summary);
  if (d.headline)   lines.push(d.headline);
  if (d.answer)     lines.push(d.answer);
  if (d.risk)       lines.push(`Risk: ${d.risk}`);
  if (d.confidence) lines.push(`Confidence: ${d.confidence}`);
  if (d.attack_techniques?.length) lines.push(`ATT&CK: ${d.attack_techniques.join(', ')}`);
  if (d.key_findings?.length) lines.push('', 'Key findings:', ...d.key_findings.map(x => '• ' + x));
  if (d.recommended_actions?.length) lines.push('', 'Recommended actions:', ...d.recommended_actions.map(x => '• ' + x));
  if (d.cited_record_ids?.length) lines.push('', `Based on record IDs: ${d.cited_record_ids.join(', ')}`);
  if (d.cached) lines.push('(cached result)');
  return lines.join('\n') || 'No answer returned.';
}

function aiExplain() {
  if (!lastQuery) return;
  aiCall('/api/ai/explain', { ioc: lastQuery }, 'aiExplainBtn');
}

function askAI() {
  const q = document.getElementById('askInput').value.trim();
  const out = document.getElementById('askOutput');
  const btn = document.getElementById('askBtn');
  if (q.length < 3) { out.textContent = 'Type a question of at least 3 characters.'; return; }
  out.textContent = 'Searching the records and thinking…';
  btn.disabled = true;
  fetch('/api/ai/ask', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ question: q }),
  })
    .then(r => r.json())
    .then(d => { out.textContent = d.status === 'ok' ? formatAIResult(d.data) : (d.message || 'AI request failed.'); })
    .catch(() => { out.textContent = 'Could not reach the server.'; })
    .finally(() => { btn.disabled = false; });
}

document.addEventListener('DOMContentLoaded', initAIStatus);
