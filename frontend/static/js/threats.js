// ════════════════════════════════════════════════════════════════
// threats.js — Threat Feed page logic
// ════════════════════════════════════════════════════════════════

let allThreats = [];
let filteredThreats = [];
let currentPage = 1;
const PAGE_SIZE = 50;

async function loadThreats() {
  const type   = document.getElementById('filterType')?.value || '';
  const source = document.getElementById('filterSource')?.value || '';
  const params = new URLSearchParams();
  if (type)   params.set('type', type);
  if (source) params.set('source', source);
  params.set('size', '500');

  try {
    const res  = await fetch(`/api/threats?${params}`);
    const data = await res.json();
    if (data.status === 'ok') {
      allThreats      = data.data;
      filteredThreats = [...allThreats];
      currentPage     = 1;
      applyClientFilters();
    }
  } catch (e) {
    showToast('Failed to load threats', 'error');
  }
}

function applyFilters() {
  currentPage = 1;
  loadThreats();
}

function applyClientFilters() {
  const search = (document.getElementById('filterSearch')?.value || '').toLowerCase();
  const sev    = document.getElementById('filterSeverity')?.value || '';

  filteredThreats = allThreats.filter(t => {
    const indicator = getIndicator(t).toLowerCase();
    const matchSearch = !search ||
      indicator.includes(search) ||
      (t.description || '').toLowerCase().includes(search) ||
      (t.threat_type || '').toLowerCase().includes(search);
    const matchSev = !sev || (t.severity || '') === sev;
    return matchSearch && matchSev;
  });

  renderTable();
  renderPagination();
  updateStats();
}

function filterTable() {
  applyClientFilters();
}

function renderTable() {
  const tbody  = document.getElementById('threatsBody');
  const start  = (currentPage - 1) * PAGE_SIZE;
  const page   = filteredThreats.slice(start, start + PAGE_SIZE);

  if (!page.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="loading-row">No threats match the current filters.</td></tr>`;
    return;
  }

  tbody.innerHTML = page.map(t => `
    <tr>
      <td class="indicator-cell">${getIndicator(t).slice(0, 55)}</td>
      <td>${typeBadge(t.threat_type)}</td>
      <td style="color:var(--text-muted)">${t.country || '—'}</td>
      <td style="color:var(--text-muted)">${t.source || '—'}</td>
      <td>${severityBadge(t.severity)}</td>
      <td>${confidenceBar(t.confidence)}</td>
      <td style="color:var(--text-muted)">${formatDate(t.timestamp || t.first_seen)}</td>
    </tr>
  `).join('');
}

function renderPagination() {
  const total = Math.ceil(filteredThreats.length / PAGE_SIZE);
  const el    = document.getElementById('pagination');
  if (!el || total <= 1) { if (el) el.innerHTML = ''; return; }

  let html = '';
  const range = 2;
  for (let i = 1; i <= total; i++) {
    if (i === 1 || i === total || Math.abs(i - currentPage) <= range) {
      html += `<button class="page-btn ${i === currentPage ? 'active' : ''}" onclick="goPage(${i})">${i}</button>`;
    } else if (Math.abs(i - currentPage) === range + 1) {
      html += `<span style="color:var(--text-muted);padding:0 4px">…</span>`;
    }
  }
  el.innerHTML = html;
}

function goPage(n) {
  currentPage = n;
  renderTable();
  renderPagination();
  window.scrollTo({top: 0, behavior: 'smooth'});
}

function updateStats() {
  const showEl   = document.getElementById('showingCount');
  const filterEl = document.getElementById('filterStatus');
  const start    = (currentPage - 1) * PAGE_SIZE + 1;
  const end      = Math.min(currentPage * PAGE_SIZE, filteredThreats.length);

  if (showEl) showEl.textContent = `Showing ${start}–${end} of ${formatNum(filteredThreats.length)} threats`;

  const filters = [];
  const type   = document.getElementById('filterType')?.value;
  const source = document.getElementById('filterSource')?.value;
  const sev    = document.getElementById('filterSeverity')?.value;
  const q      = document.getElementById('filterSearch')?.value;
  if (type)   filters.push(`type: ${type}`);
  if (source) filters.push(`source: ${source}`);
  if (sev)    filters.push(`severity: ${sev}`);
  if (q)      filters.push(`search: "${q}"`);
  if (filterEl) filterEl.textContent = filters.length ? filters.join(', ') : 'No filters active';
}

function sortTable(field) {
  filteredThreats.sort((a, b) => {
    const va = field === 'indicator' ? getIndicator(a) : (a[field] || '');
    const vb = field === 'indicator' ? getIndicator(b) : (b[field] || '');
    return String(va).localeCompare(String(vb));
  });
  currentPage = 1;
  renderTable();
}

function exportCSV() {
  const headers = ['Indicator','Threat Type','Country','Source','Severity','Confidence','Timestamp'];
  const rows    = filteredThreats.map(t => [
    getIndicator(t), t.threat_type, t.country, t.source,
    t.severity, t.confidence, t.timestamp
  ].map(v => `"${(v||'').toString().replace(/"/g,'""')}"`).join(','));

  const csv  = [headers.join(','), ...rows].join('\n');
  const blob = new Blob([csv], {type: 'text/csv'});
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href     = url;
  a.download = `cti-threats-${new Date().toISOString().slice(0,10)}.csv`;
  a.click();
  URL.revokeObjectURL(url);
  showToast(`✓ Exported ${filteredThreats.length} threats`, 'success');
}

loadThreats();
