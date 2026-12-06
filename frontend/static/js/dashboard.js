// ════════════════════════════════════════════════════════════════
// dashboard.js — Overview page logic
// ════════════════════════════════════════════════════════════════

let timelineChartObj = null;
let typeChartObj     = null;
let threatMap        = null;
let markerLayer      = null;

// Country → approximate lat/lng
const COUNTRY_COORDS = {
  'Russia':         [61.52, 105.31],  'China':          [35.86, 104.19],
  'United States':  [37.09, -95.71],  'Germany':        [51.16, 10.45],
  'Netherlands':    [52.13, 5.29],    'Brazil':         [-14.23, -51.93],
  'Ukraine':        [48.37, 31.16],   'France':         [46.23, 2.21],
  'United Kingdom': [55.37, -3.43],   'India':          [20.59, 78.96],
  'Romania':        [45.94, 24.96],   'Canada':         [56.13, -106.34],
  'South Korea':    [35.90, 127.76],  'Japan':          [36.20, 138.25],
  'Bulgaria':       [42.73, 25.48],   'Poland':         [51.91, 19.14],
  'Turkey':         [38.96, 35.24],   'Iran':           [32.42, 53.68],
  'Italy':          [41.87, 12.56],   'Singapore':      [1.35, 103.81],
  'Vietnam':        [14.05, 108.27],  'Pakistan':       [30.37, 69.34],
  'Indonesia':      [-0.78, 113.92],  'Mexico':         [23.63, -102.55],
  'Argentina':      [-38.41, -63.61], 'Australia':      [-25.27, 133.77],
  'Czech Republic': [49.81, 15.47],   'Hungary':        [47.16, 19.50],
  'Unknown':        [0, 0]
};

// Chart.js global defaults
Chart.defaults.color = '#475569';
Chart.defaults.borderColor = '#1e2d45';
Chart.defaults.font.family = "'DM Sans', sans-serif";

async function loadDashboard() {
  try {
    const [statsRes, threatsRes] = await Promise.all([
      fetch('/api/stats'),
      fetch('/api/threats?size=100')
    ]);
    const statsData   = await statsRes.json();
    const threatsData = await threatsRes.json();

    if (statsData.status === 'ok')  renderStats(statsData.data);
    if (threatsData.status === 'ok') renderRecentThreats(threatsData.data);
  } catch (e) {
    console.error('Dashboard load error:', e);
    showToast('Could not load dashboard data', 'error');
  }
}

function renderStats(stats) {
  // ── KPIs ──
  document.getElementById('totalThreats').textContent = formatNum(stats.total);

  const ipCount      = stats.by_type.find(t => t.key === 'botnet' || t.key === 'scanner' || t.key === 'malicious');
  const phishCount   = stats.by_type.find(t => t.key === 'phishing');
  const malwareCount = stats.by_type.find(t => t.key === 'malware');

  // Sum IP-type threats
  const ipTotal = stats.by_type
    .filter(t => ['botnet','scanner','malicious'].includes(t.key))
    .reduce((acc, t) => acc + t.count, 0);

  document.getElementById('maliciousIPs').textContent     = formatNum(ipTotal);
  document.getElementById('phishingDomains').textContent  = formatNum(phishCount?.count || 0);
  document.getElementById('malwareHashes').textContent    = formatNum(malwareCount?.count || 0);

  // ── Timeline Chart ──
  renderTimeline(stats.timeline);

  // ── Type Donut ──
  renderTypeChart(stats.by_type);

  // ── Countries ──
  renderCountries(stats.by_country);

  // ── Sources ──
  renderSources(stats.by_source);

  // ── Map ──
  renderMap(stats.by_country);
}

function renderTimeline(timeline) {
  const ctx = document.getElementById('timelineChart');
  if (!ctx) return;

  const labels = timeline.map(t => {
    const d = new Date(t.date);
    return d.toLocaleDateString('en-GB', {day:'2-digit', month:'short'});
  });
  const values = timeline.map(t => t.count);

  if (timelineChartObj) timelineChartObj.destroy();

  timelineChartObj = new Chart(ctx, {
    type: 'line',
    data: {
      labels,
      datasets: [{
        label: 'Threats',
        data: values,
        fill: true,
        backgroundColor: 'rgba(59,130,246,0.08)',
        borderColor: '#3b82f6',
        borderWidth: 2,
        pointBackgroundColor: '#3b82f6',
        pointRadius: 3,
        pointHoverRadius: 5,
        tension: 0.4
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: {
          grid: { color: 'rgba(30,45,69,0.5)' },
          ticks: { maxTicksLimit: 10, font: { size: 10 } }
        },
        y: {
          grid: { color: 'rgba(30,45,69,0.5)' },
          ticks: { font: { size: 10 } }
        }
      }
    }
  });
}

function renderTypeChart(byType) {
  const ctx = document.getElementById('typeChart');
  if (!ctx || !byType.length) return;

  const COLORS = ['#ef4444','#f97316','#a855f7','#06b6d4','#eab308','#22c55e','#3b82f6'];

  if (typeChartObj) typeChartObj.destroy();
  typeChartObj = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels: byType.map(t => t.key.charAt(0).toUpperCase() + t.key.slice(1)),
      datasets: [{
        data: byType.map(t => t.count),
        backgroundColor: COLORS.slice(0, byType.length),
        borderColor: '#111827',
        borderWidth: 2,
        hoverOffset: 6
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '60%',
      plugins: {
        legend: {
          position: 'bottom',
          labels: { boxWidth: 10, padding: 12, font: { size: 11 } }
        }
      }
    }
  });
}

function renderCountries(byCountry) {
  const el = document.getElementById('countriesList');
  if (!el) return;
  const max = byCountry[0]?.count || 1;
  el.innerHTML = byCountry.slice(0, 10).map((c, i) => `
    <div class="rank-item">
      <span class="rank-num">${i + 1}</span>
      <span class="rank-name">${c.key}</span>
      <div class="rank-bar-wrap">
        <div class="rank-bar" style="width:${Math.round(c.count/max*100)}%"></div>
      </div>
      <span class="rank-count">${formatNum(c.count)}</span>
    </div>
  `).join('');
}

function renderSources(bySrc) {
  const el = document.getElementById('sourcesList');
  if (!el) return;
  el.innerHTML = bySrc.map(s => `
    <div class="source-item">
      <div style="display:flex;align-items:center">
        <span class="source-dot"></span>
        <span class="source-name">${s.key}</span>
      </div>
      <span class="source-count">${formatNum(s.count)}</span>
    </div>
  `).join('');
}

function renderMap(byCountry) {
  if (!threatMap) {
    threatMap = L.map('threatMap', {
      zoomControl: true,
      scrollWheelZoom: false,
      attributionControl: false
    }).setView([20, 10], 2);

    L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
      maxZoom: 6
    }).addTo(threatMap);

    markerLayer = L.layerGroup().addTo(threatMap);
  } else {
    markerLayer.clearLayers();
  }

  const max = byCountry[0]?.count || 1;
  byCountry.forEach(c => {
    const coords = COUNTRY_COORDS[c.key];
    if (!coords || (coords[0] === 0 && coords[1] === 0)) return;
    const radius = 6 + Math.round((c.count / max) * 22);
    const opacity = 0.4 + (c.count / max) * 0.5;

    L.circleMarker(coords, {
      radius,
      fillColor:   '#ef4444',
      fillOpacity: opacity,
      color:       '#f97316',
      weight:      1,
      opacity:     0.8
    }).bindPopup(`
      <div style="font-family:var(--font-mono);font-size:12px;color:#e2e8f0;background:#111827;padding:8px;border-radius:4px">
        <strong>${c.key}</strong><br/>
        ${formatNum(c.count)} threats
      </div>
    `).addTo(markerLayer);
  });
}

function renderRecentThreats(threats) {
  const tbody = document.getElementById('recentThreatsBody');
  if (!tbody) return;
  tbody.innerHTML = threats.slice(0, 20).map(t => `
    <tr>
      <td class="indicator-cell">${getIndicator(t).slice(0, 40)}</td>
      <td>${typeBadge(t.threat_type)}</td>
      <td style="color:var(--text-muted)">${t.source || '—'}</td>
      <td>${severityBadge(t.severity)}</td>
      <td style="color:var(--text-muted)">${formatDate(t.timestamp)}</td>
    </tr>
  `).join('');
}

// ── Auto-refresh every 60s ──
loadDashboard();
setInterval(loadDashboard, 60000);
