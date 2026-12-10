(function () {
  'use strict';

  const dialog = document.getElementById('searchDialog');
  if (!dialog) return;

  const trigger = document.querySelector('.search-trigger');
  const input = document.getElementById('searchInput');
  const results = document.getElementById('searchResults');
  const status = document.getElementById('searchStatus');
  const indexUrl = new URL(dialog.dataset.indexUrl, document.baseURI);
  let fuse;
  let loading;

  function renderResults() {
    results.replaceChildren();
    status.classList.remove('visually-hidden');
    status.textContent = '';
    const query = input.value.trim();
    if (!query) return;

    const matches = fuse.search(query).slice(0, 8);
    for (const { item } of matches) {
      const link = document.createElement('a');
      link.className = 'search-result-item';
      link.href = item.url;

      const title = document.createElement('div');
      title.className = 'search-result-title';
      title.textContent = item.title;
      const snippet = document.createElement('div');
      snippet.className = 'search-result-snippet';
      const content = item.content || '';
      snippet.textContent = content.length > 120 ? content.slice(0, 120) + '…' : content;

      link.append(title, snippet);
      results.append(link);
    }
    results.scrollTop = 0;
    if (matches.length) {
      status.classList.add('visually-hidden');
      status.textContent = matches.length === 1 ? '1 result' : matches.length + ' results';
    } else {
      status.textContent = 'No results found';
    }
  }

  async function loadSearchIndex() {
    try {
      const response = await fetch(indexUrl);
      if (!response.ok) throw new Error('Search index returned HTTP ' + response.status);
      const entries = await response.json();
      if (!Array.isArray(entries)) throw new Error('Invalid search index format');
      const documents = [];
      for (const item of entries) {
        if (!item || typeof item.url !== 'string' || !item.url.trim() || typeof item.title !== 'string') continue;
        let url;
        try {
          url = new URL(item.url, indexUrl);
        } catch {
          continue;
        }
        if (!['http:', 'https:'].includes(url.protocol) || url.origin !== indexUrl.origin) continue;
        documents.push({
          title: item.title,
          content: typeof item.content === 'string' ? item.content : '',
          url: url.href,
        });
      }
      fuse = new Fuse(documents, { keys: ['title', 'content'], threshold: 0.3 });
    } catch (error) {
      console.error('Failed to load search index:', error);
    }
  }

  function openSearch() {
    if (dialog.open) {
      input.focus();
      return;
    }

    input.value = '';
    results.replaceChildren();
    status.classList.remove('visually-hidden');
    status.textContent = '';
    dialog.showModal();
    if (fuse) return;

    status.textContent = 'Loading search…';
    if (!loading) {
      loading = loadSearchIndex().then(function () {
        loading = undefined;
        if (!dialog.open) return;
        if (fuse) renderResults();
        else status.textContent = 'Search unavailable. Close and reopen Search to retry.';
      });
    }
  }

  trigger.addEventListener('click', openSearch);
  dialog.addEventListener('click', function (event) {
    if (event.target === dialog) dialog.close();
  });
  input.addEventListener('input', function () {
    if (fuse) renderResults();
  });
  document.addEventListener('keydown', function (event) {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      openSearch();
    }
  });
})();
