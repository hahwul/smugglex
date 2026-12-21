/* Keep the table of contents in sync with the reading position. */
document.addEventListener('DOMContentLoaded', function () {
  const main = document.querySelector('.docs-main');
  const tocNav = document.getElementById('tocNav');
  const tocAside = document.getElementById('docsToc');
  if (!main || !tocNav || !tocAside) return;

  const headings = Array.from(main.querySelectorAll('h2[id], h3[id]'));
  if (headings.length < 2) return;

  const links = headings.map(function (heading) {
    const link = document.createElement('a');
    link.href = '#' + encodeURIComponent(heading.id);
    link.textContent = heading.textContent;
    if (heading.tagName === 'H3') link.classList.add('toc-h3');
    tocNav.appendChild(link);
    return link;
  });
  tocAside.hidden = false;

  const toggle = tocAside.querySelector('.toc-toggle');
  toggle.addEventListener('click', function () {
    const expanded = toggle.getAttribute('aria-expanded') === 'true';
    toggle.setAttribute('aria-expanded', String(!expanded));
    if (!expanded) scheduleUpdate();
  });
  tocNav.addEventListener('click', function (event) {
    if (event.target.closest('a')) toggle.setAttribute('aria-expanded', 'false');
  });

  let activeLink;
  let framePending = false;

  function updateActive() {
    framePending = false;
    if (!tocNav.getClientRects().length) return;

    const root = document.scrollingElement;
    const offset = parseFloat(getComputedStyle(root).scrollPaddingTop) || 0;
    const scrollEnd = root.scrollHeight - root.clientHeight;
    const atEnd = root.scrollTop >= scrollEnd - 1;
    const targetIndex = atEnd ? headings.indexOf(main.querySelector(':target')) : -1;
    let activeIndex = 0;
    if (targetIndex >= 0 && headings[targetIndex].getBoundingClientRect().top >= offset - 1) {
      activeIndex = targetIndex;
    } else if (atEnd && scrollEnd > 0) {
      activeIndex = headings.length - 1;
    } else {
      for (let index = 0; index < headings.length; index++) {
        if (headings[index].getBoundingClientRect().top > offset + 1) break;
        activeIndex = index;
      }
    }

    const link = links[activeIndex];
    if (activeLink === link) return;
    if (activeLink) {
      activeLink.classList.remove('active');
      activeLink.removeAttribute('aria-current');
    }
    link.classList.add('active');
    link.setAttribute('aria-current', 'location');
    activeLink = link;
  }

  function scheduleUpdate() {
    if (framePending) return;
    framePending = true;
    requestAnimationFrame(updateActive);
  }

  window.addEventListener('scroll', scheduleUpdate, { passive: true });
  window.addEventListener('resize', scheduleUpdate);
  window.addEventListener('hashchange', scheduleUpdate);
  scheduleUpdate();
});
