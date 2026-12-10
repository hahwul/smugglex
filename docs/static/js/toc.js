/* Table of contents — builds from headings, highlights active via
   IntersectionObserver (no scroll listeners). */
document.addEventListener('DOMContentLoaded', function () {
  var main = document.querySelector('.docs-main');
  var tocNav = document.getElementById('tocNav');
  var tocAside = document.getElementById('docsToc');
  if (!main || !tocNav || !tocAside) return;

  var headings = main.querySelectorAll('h2[id], h3[id]');
  if (headings.length < 2) { tocAside.classList.add('hidden'); return; }

  var links = new Map();
  headings.forEach(function (h) {
    var a = document.createElement('a');
    a.href = '#' + encodeURIComponent(h.id);
    links.set(h.id, a);
    a.textContent = h.textContent;
    if (h.tagName === 'H3') a.classList.add('toc-h3');
    tocNav.appendChild(a);
  });

  function setActive(id) {
    links.forEach(function (link, headingId) {
      var active = headingId === id;
      link.classList.toggle('active', active);
      if (active) link.setAttribute('aria-current', 'location');
      else link.removeAttribute('aria-current');
    });
  }

  setActive(headings[0].id);
  if (!('IntersectionObserver' in window)) return;

  var visible = new Set();
  var io = new IntersectionObserver(function (entries) {
    entries.forEach(function (e) {
      if (e.isIntersecting) visible.add(e.target.id);
      else visible.delete(e.target.id);
    });
    var current = null;
    headings.forEach(function (h) { if (!current && visible.has(h.id)) current = h.id; });
    if (!current) {
      headings.forEach(function (h) { if (h.getBoundingClientRect().top < 120) current = h.id; });
    }
    setActive(current || headings[0].id);
  }, { rootMargin: '-70px 0px -70% 0px', threshold: 0 });

  headings.forEach(function (h) { io.observe(h); });
});
