// ════════════════════════════════════════════════════════════════
// news.js — Intel News page logic
// ════════════════════════════════════════════════════════════════

let allArticles = [];
let activeFilter = 'all';

async function loadNews() {
  const grid = document.getElementById('newsGrid');
  grid.innerHTML = '<div class="news-loading">⟳ Loading intelligence feed...</div>';
  try {
    const res  = await fetch('/api/news');
    const data = await res.json();
    if (data.status === 'ok') {
      allArticles = data.data;
      renderNews();
    }
  } catch (e) {
    grid.innerHTML = '<div class="news-loading">Could not load news feed.</div>';
    showToast('News feed unavailable', 'error');
  }
}

function filterNews(source, btn) {
  activeFilter = source;
  document.querySelectorAll('.pill-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  renderNews();
}

function renderNews() {
  const grid = document.getElementById('newsGrid');
  const list = activeFilter === 'all'
    ? allArticles
    : allArticles.filter(a => a.source === activeFilter);

  if (!list.length) {
    grid.innerHTML = '<div class="news-loading">No articles found.</div>';
    return;
  }

  grid.innerHTML = list.map(a => `
    <a class="news-card" href="${a.url}" target="_blank" rel="noopener">
      <span class="news-source">${a.source}</span>
      <h3 class="news-title">${escapeHtml(a.title)}</h3>
      <p class="news-summary">${escapeHtml(stripHtml(a.summary))}</p>
      <span class="news-date">${formatDate(a.published)}</span>
    </a>
  `).join('');
}

function stripHtml(html) {
  const tmp = document.createElement('div');
  tmp.innerHTML = html;
  return tmp.textContent || tmp.innerText || '';
}

function escapeHtml(str) {
  return str
    .replace(/&/g,'&amp;')
    .replace(/</g,'&lt;')
    .replace(/>/g,'&gt;')
    .replace(/"/g,'&quot;');
}

loadNews();
