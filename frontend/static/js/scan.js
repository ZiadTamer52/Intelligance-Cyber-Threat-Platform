// ════════════════════════════════════════════════════════════════
// scan.js — Upload & static scan. Everything from the file is shown as
// text (textContent), never as HTML, because file names and strings are untrusted.
// ════════════════════════════════════════════════════════════════

const MAX_SCAN_BYTES = 32 * 1024 * 1024;
const scanState = { files: [] };

document.addEventListener('DOMContentLoaded', () => {
  const input = document.getElementById('scanInput');
  const drop = document.getElementById('scanDrop');
  const btn = document.getElementById('scanBtn');
  if (!input || !drop || !btn) return;

  input.addEventListener('change', () => setScanFiles(Array.from(input.files).slice(0, 2)));
  drop.addEventListener('dragover', e => { e.preventDefault(); drop.style.borderColor = 'var(--accent, #4af)'; });
  drop.addEventListener('dragleave', () => { drop.style.borderColor = ''; });
  drop.addEventListener('drop', e => {
    e.preventDefault();
    drop.style.borderColor = '';
    const files = Array.from(e.dataTransfer.files).slice(0, 2);
    if (files.length) setScanFiles(files);
  });
  btn.addEventListener('click', runFileScan);
});

function setScanFiles(files) {
  scanState.files = files || [];
  document.getElementById('scanFileName').textContent = scanState.files.length
    ? scanState.files.map(f => `${f.name} (${formatBytes(f.size)})`).join('  +  ')
    : 'No file chosen';
  document.getElementById('scanBtn').disabled = !scanState.files.length;
  document.getElementById('scanResult').textContent = '';
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

async function runFileScan() {
  const files = scanState.files;
  const btn = document.getElementById('scanBtn');
  const out = document.getElementById('scanResult');
  if (!files.length) return;
  if (files.some(f => f.size > MAX_SCAN_BYTES)) { showToast('A file is over 32 MB', 'error'); return; }

  btn.disabled = true;
  btn.textContent = 'Scanning…';
  out.textContent = 'Hashing the file and checking indicators. The file is not run.';

  const form = new FormData();
  files.forEach(f => form.append('file', f));
  try {
    const res = await fetch('/api/scan/file', { method: 'POST', body: form });
    if (res.status === 413) { out.textContent = 'File is too large (max 32 MB).'; return; }
    const data = await res.json();
    if (data.status !== 'ok') { out.textContent = data.message || 'Scan failed.'; return; }
    renderScan(out, data.data);
  } catch (e) {
    out.textContent = 'Could not reach the server.';
  } finally {
    btn.disabled = false;
    btn.textContent = 'SCAN FILE';
  }
}

// ── rendering helpers (all text via textContent) ─────────────────────

function el(tag, text, style) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (style) node.style.cssText = style;
  return node;
}

function keyValueBlock(pairs) {
  const wrap = el('div', undefined, 'display:grid;grid-template-columns:140px 1fr;gap:4px 12px;font-size:12px;');
  pairs.forEach(([k, v]) => {
    wrap.appendChild(el('span', k, 'color:var(--text-secondary);'));
    wrap.appendChild(el('span', v === undefined || v === null || v === '' ? '—' : v, 'word-break:break-all;font-family:monospace;'));
  });
  return wrap;
}

function sectionTitle(text) {
  return el('div', text, 'font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--text-secondary);margin:14px 0 6px;');
}

const VERDICT_TITLES = {
  known_malicious: '⚠ KNOWN MALICIOUS',
  bad_indicators: '⚠ BAD INDICATORS FOUND',
  suspicious: '⚠ SUSPICIOUS',
  no_match: '? NO MATCH',
};

function renderScan(root, d) {
  root.textContent = '';

  const banner = el('div', `${VERDICT_TITLES[d.verdict] || d.verdict} — ${d.verdict_label}`, 'position:static;');
  banner.className = 'verdict-banner';
  if (d.verdict === 'no_match') banner.style.color = 'var(--orange)';
  else banner.classList.add('verdict-malicious');
  root.appendChild(banner);

  root.appendChild(sectionTitle('File'));
  root.appendChild(keyValueBlock([
    ['Name', d.filename],
    ['Size', formatBytes(d.size_bytes)],
    ['Detected type', d.file_type],
    ['Name says', d.name_extension ? '.' + d.name_extension : '(no extension)'],
    ['Content says', d.real_extension ? '.' + d.real_extension : 'not a recognised type'],
    ...(d.shortcut && !d.shortcut.error ? [
      ['Shortcut target', d.shortcut.target || '(not stored)'],
      ['Shortcut arguments', d.shortcut.arguments || '(none)'],
      ['Runs', d.shortcut.runs && d.shortcut.runs.length ? d.shortcut.runs.join(', ') : '(no script or program named)'],
      ['Launched file', d.shortcut.target_file
        ? `${d.shortcut.target_file.name} (${d.shortcut.target_file.content_says ? '.' + d.shortcut.target_file.content_says : 'unknown'}), uploaded with this shortcut`
        : `not uploaded. Select it together with this shortcut (two files max) to see what it does.`],
    ] : []),
    ['Entropy', `${d.entropy} / 8`],
    ['SHA-256', d.hashes.sha256],
    ['SHA-1', d.hashes.sha1],
    ['MD5', d.hashes.md5],
  ]));

  if (d.warnings.length) {
    root.appendChild(sectionTitle('Warnings'));
    d.warnings.forEach(w => root.appendChild(el('div', '• ' + w, 'font-size:12px;color:var(--orange);margin-bottom:4px;')));
  }

  root.appendChild(sectionTitle('AI analysis'));
  root.appendChild(aiAnalysisBlock(d.ai_analysis));

  root.appendChild(sectionTitle(`Behaviour rules that matched · behaviour risk: ${d.behaviour_risk || 'none'}`));
  if (!d.behaviour_indicators.length) {
    root.appendChild(el('div', 'None of the built-in behaviour rules matched the readable text.', 'font-size:12px;'));
  } else {
    d.behaviour_indicators.forEach(b => {
      const line = el('div', undefined, 'font-size:12px;margin-bottom:6px;');
      line.appendChild(el('strong', `${b.term}`, 'color:var(--text-primary);'));
      line.appendChild(el('span', ` ×${b.count}: ${b.meaning}. ATT&CK ${b.attack.join(', ')}`, 'color:var(--text-secondary);'));
      root.appendChild(line);
    });
  }

  root.appendChild(sectionTitle('Indicators found in the readable text'));
  root.appendChild(indicatorLinks(d.indicators_found, d.indicator_samples || {}));
  if (d.indicator_note) root.appendChild(el('div', '⚠ ' + d.indicator_note, 'font-size:12px;color:var(--orange);margin-top:6px;'));

  root.appendChild(sectionTitle('Matches in the local threat database'));
  if (!d.local_matches.length) {
    root.appendChild(el('div', 'None.', 'font-size:12px;'));
  } else {
    root.appendChild(matchTable(d.local_matches));
  }

  root.appendChild(sectionTitle('Hybrid Analysis'));
  root.appendChild(hybridLine(d.hybrid_analysis));

  if (d.local_matches.length) {
    const aiBtn = el('button', 'Explain top match with AI', 'margin-top:12px;');
    aiBtn.className = 'search-submit';
    const aiOut = el('pre', '', 'white-space:pre-wrap;font-family:inherit;font-size:12px;margin:8px 0 0;');
    aiBtn.addEventListener('click', () => explainTopMatch(d.local_matches[0].matched_on, aiBtn, aiOut));
    root.appendChild(aiBtn);
    root.appendChild(aiOut);
  }

  root.appendChild(el('div',
    'Static scan only: the file was not run. Strings can include benign names, so check the matches before acting. A "no match" result is not proof that the file is safe.',
    'font-size:11px;color:var(--text-muted);margin-top:14px;line-height:1.5;'));
}

function matchTable(rows) {
  const table = el('table', undefined, 'width:100%;font-size:12px;border-collapse:collapse;');
  const head = el('tr');
  ['Matched', 'Type', 'Threat', 'Source', 'Severity'].forEach(h => head.appendChild(el('th', h, 'text-align:left;padding:4px 6px;color:var(--text-secondary);')));
  table.appendChild(head);
  rows.forEach(r => {
    const tr = el('tr');
    [r.matched_on, r.matched_type, r.threat_type, r.source, r.severity].forEach(v =>
      tr.appendChild(el('td', v || '—', 'padding:4px 6px;word-break:break-all;')));
    table.appendChild(tr);
  });
  return table;
}

function hybridLine(ha) {
  const wrap = el('div', undefined, 'font-size:12px;');
  if (ha.status === 'found') {
    wrap.textContent = `Verdict: ${ha.verdict || 'no verdict'} · threat score ${ha.threat_score ?? '—'} · family ${ha.family || '—'} · `;
    if (ha.report_url && ha.report_url.startsWith('https://www.hybrid-analysis.com/')) {
      const a = el('a', 'open report', 'color:var(--accent);');
      a.href = ha.report_url;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      wrap.appendChild(a);
    }
  } else if (ha.status === 'not_found') {
    wrap.textContent = 'No report for this file in Hybrid Analysis.';
  } else {
    wrap.textContent = ha.message || 'Not checked.';
  }
  return wrap;
}

async function explainTopMatch(ioc, btn, out) {
  btn.disabled = true;
  out.textContent = 'Analysing…';
  try {
    const res = await fetch('/api/ai/explain', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ioc }),
    });
    const data = await res.json();
    if (data.status !== 'ok') { out.textContent = data.message || 'AI request failed.'; return; }
    const d = data.data;
    const lines = [d.summary, `Risk: ${d.risk}`];
    if (d.attack_techniques?.length) lines.push(`ATT&CK: ${d.attack_techniques.join(', ')}`);
    if (d.recommended_actions?.length) lines.push('', 'Recommended actions:', ...d.recommended_actions.map(x => '• ' + x));
    out.textContent = lines.join('\n');
  } catch (e) {
    out.textContent = 'Could not reach the server.';
  } finally {
    btn.disabled = false;
  }
}

// ── AI analysis of the scan evidence (never changes the verdict) ──────

function aiAnalysisBlock(a) {
  const wrap = el('div', undefined, 'font-size:12px;line-height:1.6;');
  if (!a) { wrap.textContent = 'Not run.'; return wrap; }
  if (a.status !== 'ok') {
    wrap.textContent = a.message || 'AI analysis is unavailable.';
    wrap.style.color = 'var(--text-secondary)';
    return wrap;
  }
  wrap.appendChild(el('div', `Confidence: ${a.confidence}`, 'color:var(--text-secondary);margin-bottom:4px;'));
  wrap.appendChild(el('div', a.summary || 'No summary returned.', 'margin-bottom:8px;'));
  if (a.likely_behaviours?.length) {
    wrap.appendChild(el('div', 'Likely behaviour:', 'color:var(--text-secondary);'));
    a.likely_behaviours.forEach(x => wrap.appendChild(el('div', '• ' + x)));
  }
  if (a.attack_techniques?.length) {
    wrap.appendChild(el('div', `ATT&CK: ${a.attack_techniques.join(', ')}`, 'margin-top:6px;'));
  }
  if (a.recommended_actions?.length) {
    wrap.appendChild(el('div', 'Next steps:', 'color:var(--text-secondary);margin-top:6px;'));
    a.recommended_actions.forEach(x => wrap.appendChild(el('div', '• ' + x)));
  }
  if (a.limitations) wrap.appendChild(el('div', 'Limits: ' + a.limitations, 'color:var(--text-muted);margin-top:6px;'));
  if (a.cited_evidence?.length) wrap.appendChild(el('div', 'Based on: ' + a.cited_evidence.join(', '), 'color:var(--text-muted);font-size:11px;'));
  if (a.cached) wrap.appendChild(el('div', '(cached result)', 'color:var(--text-muted);font-size:11px;'));
  return wrap;
}

// ── Indicator list popup (click a count to see the actual values) ─────

function indicatorLinks(counts, samples) {
  const wrap = el('div', undefined, 'font-size:12px;color:var(--text-secondary);line-height:1.7;');
  const kinds = [['ips', 'IP addresses'], ['domains', 'domains'], ['urls', 'URLs']];
  kinds.forEach(([key, label], i) => {
    if (i) wrap.appendChild(document.createTextNode(', '));
    const n = counts[key] ?? 0;
    if (n === 0) { wrap.appendChild(document.createTextNode(`0 ${label}`)); return; }
    const btn = el('button', `${n} ${label}`,
      'background:none;border:none;padding:0;color:var(--accent, #4af);text-decoration:underline;cursor:pointer;font:inherit;');
    btn.addEventListener('click', () => showIndicatorPopup(label, samples[key] || [], n));
    wrap.appendChild(btn);
  });
  wrap.appendChild(document.createTextNode('. Only exact matches in the threat database count as hits. Click a number to see the list.'));
  return wrap;
}

function onPopupKey(e) {
  if (e.key === 'Escape') closeIndicatorPopup();
}

function closeIndicatorPopup() {
  const existing = document.getElementById('indicatorPopup');
  if (existing) existing.remove();
  document.removeEventListener('keydown', onPopupKey);
}

function showIndicatorPopup(label, items, total) {
  closeIndicatorPopup();

  const overlay = el('div', undefined,
    'position:fixed;inset:0;background:rgba(0,0,0,.6);display:flex;align-items:center;justify-content:center;z-index:1000;padding:16px;');
  overlay.id = 'indicatorPopup';
  overlay.addEventListener('click', e => { if (e.target === overlay) closeIndicatorPopup(); });

  const panel = el('div', undefined,
    'background:var(--bg-card, #111827);border:1px solid var(--border, #334155);border-radius:8px;max-width:640px;width:100%;max-height:70vh;display:flex;flex-direction:column;');

  const head = el('div', undefined,
    'display:flex;justify-content:space-between;align-items:center;padding:12px 16px;border-bottom:1px solid var(--border, #334155);');
  head.appendChild(el('strong', `${total} ${label} found in the readable text`));
  const close = el('button', '×', 'background:none;border:none;color:inherit;font-size:20px;cursor:pointer;');
  close.addEventListener('click', closeIndicatorPopup);
  head.appendChild(close);

  const body = el('div', undefined,
    'padding:12px 16px;overflow:auto;font-family:monospace;font-size:12px;line-height:1.7;word-break:break-all;');
  items.forEach(v => body.appendChild(el('div', v)));
  if (items.length < total) body.appendChild(el('div', `… ${total - items.length} more not shown`, 'color:var(--text-muted);'));

  const foot = el('div', undefined,
    'padding:10px 16px;border-top:1px solid var(--border, #334155);display:flex;gap:8px;justify-content:space-between;align-items:center;');
  foot.appendChild(el('span', 'Text found inside the file. These are not confirmed threats.', 'font-size:11px;color:var(--text-muted);'));
  const copy = el('button', 'Copy list', 'padding:6px 12px;cursor:pointer;');
  copy.addEventListener('click', () => {
    if (navigator.clipboard) navigator.clipboard.writeText(items.join('\n'));
    copy.textContent = 'Copied';
  });
  foot.appendChild(copy);

  panel.append(head, body, foot);
  overlay.appendChild(panel);
  document.body.appendChild(overlay);
  document.addEventListener('keydown', onPopupKey);
}
