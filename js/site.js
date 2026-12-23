/* smugglex — site interactions
   - scroll reveal (IntersectionObserver, no scroll listeners)
   - mobile nav toggle
   - copy buttons (install + docs code blocks)
   - active sidebar / nav link
   Reduced motion is honored in CSS (.reveal forced visible). */

(function () {
  "use strict";

  /* ---------- Reveal on scroll ---------- */
  function initReveal() {
    var els = document.querySelectorAll(".reveal");
    if (!els.length) return;
    if (!("IntersectionObserver" in window)) {
      els.forEach(function (el) { el.classList.add("in"); });
      return;
    }
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); }
      });
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });
    els.forEach(function (el) { io.observe(el); });
    document.body.classList.add("reveal-ready");
  }

  /* ---------- Mobile nav ---------- */
  var navToggle = document.querySelector(".nav-toggle");
  var navPanel = document.getElementById("docsSidebar") || document.getElementById("navLinks");

  window.toggleNav = function () {
    if (document.body.classList.contains("nav-open")) {
      window.closeNav();
    } else {
      document.body.classList.add("nav-open");
      navToggle.setAttribute("aria-expanded", "true");
      var firstLink = navPanel.querySelector("a");
      if (firstLink) {
        navPanel.scrollTop = 0;
        firstLink.focus({ preventScroll: true });
      }
    }
  };
  window.closeNav = function (restoreToggleFocus = false) {
    if (!document.body.classList.contains("nav-open")) return;
    var focusWasInPanel = navPanel.contains(document.activeElement);
    document.body.classList.remove("nav-open");
    navToggle.setAttribute("aria-expanded", "false");
    if ((restoreToggleFocus || focusWasInPanel) && navToggle.offsetWidth > 0) navToggle.focus();
  };

  /* ---------- Copy helpers ---------- */
  var copyFeedback = new WeakMap();
  function flash(btn, success, text) {
    var state = copyFeedback.get(btn) || {
      html: btn.innerHTML,
      label: btn.getAttribute("aria-label")
    };
    clearTimeout(state.timer);
    var message = success ? "Copied" : "Copy failed";
    var icon = success ? "i-check" : "i-x";
    btn.classList.toggle("copied", success);
    btn.innerHTML = '<svg class="ico"><use href="#' + icon + '"/></svg>' + (text ? " " + message : "");
    btn.setAttribute("aria-label", message);
    state.timer = setTimeout(function () {
      btn.classList.remove("copied");
      btn.innerHTML = state.html;
      if (state.label === null) btn.removeAttribute("aria-label");
      else btn.setAttribute("aria-label", state.label);
      copyFeedback.delete(btn);
    }, 1600);
    copyFeedback.set(btn, state);
  }

  async function writeClip(text) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (error) {
      // Fall back when clipboard access is denied.
    }

    var previousFocus = document.activeElement;
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      return document.execCommand("copy");
    } catch (error) {
      return false;
    } finally {
      ta.remove();
      if (previousFocus) previousFocus.focus({ preventScroll: true });
    }
  }
  window.copyClip = async function (btn) {
    flash(btn, await writeClip(btn.dataset.clip || ""), true);
  };

  /* ---------- Copy buttons on docs code blocks ---------- */
  function initCodeCopy() {
    var pres = document.querySelectorAll(".docs-main pre");
    pres.forEach(function (pre) {
      if (pre.querySelector(".copy-code")) return;
      var code = pre.querySelector("code");
      var fallbackText = pre.textContent;
      var btn = document.createElement("button");
      btn.className = "copy-code";
      btn.type = "button";
      btn.setAttribute("aria-label", "Copy code");
      btn.innerHTML = '<svg class="ico"><use href="#i-copy"/></svg>';
      btn.addEventListener("click", async function () {
        var text = code ? code.textContent : fallbackText;
        flash(btn, await writeClip(text.replace(/\n$/, "")), false);
      });
      pre.appendChild(btn);
    });
  }

  /* ---------- Active nav / sidebar link ---------- */
  function samePath(a, b) {
    var norm = function (p) { return p.replace(/\/index\.html$/, "/").replace(/\/$/, "") || "/"; };
    return norm(a) === norm(b);
  }
  function initActive() {
    var here = location.pathname;
    document.querySelectorAll(".sb-links a, .nav-links a").forEach(function (a) {
      var p;
      try { p = new URL(a.href).pathname; } catch (e) { return; }
      if (samePath(p, here)) {
        a.classList.add("active");
        a.setAttribute("aria-current", "page");
      } else if (a.closest(".nav-links") && here.startsWith(p)) {
        a.classList.add("active");
        a.setAttribute("aria-current", "location");
      }
    });
  }

  /* Keep wide tables and code keyboard-scrollable without tab stops on short blocks. */
  function initScrollRegions() {
    document.querySelectorAll(".prose table").forEach(function (table) {
      var wrapper = document.createElement("div");
      wrapper.className = "table-scroll";
      table.before(wrapper);
      wrapper.appendChild(table);
    });

    var regions = document.querySelectorAll(".table-scroll, .prose pre > code");
    if (!regions.length) return;

    function updateFocus(region) {
      if (region.scrollWidth > region.clientWidth) region.tabIndex = 0;
      else region.removeAttribute("tabindex");
    }

    if (!window.ResizeObserver) {
      regions.forEach(function (region) { region.tabIndex = 0; });
      return;
    }
    var observer = new ResizeObserver(function (entries) {
      entries.forEach(function (entry) { updateFocus(entry.target); });
    });
    regions.forEach(function (region) { observer.observe(region); });
    document.fonts.ready.then(function () { regions.forEach(updateFocus); });
  }

  /* ---------- Wiring ---------- */
  function ready() {
    initReveal();
    initScrollRegions();
    initCodeCopy();
    initActive();
    if (!navToggle || !navPanel) return;
    navToggle.setAttribute("aria-controls", navPanel.id);
    navPanel.addEventListener("click", function (event) {
      if (event.target.closest("a")) window.closeNav();
    });
    document.addEventListener("focusin", function (event) {
      if (event.target !== navToggle && !navPanel.contains(event.target) && !event.target.closest("dialog")) {
        window.closeNav();
      }
    });
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && !document.querySelector("dialog[open]")) window.closeNav();
    });
    window.addEventListener("resize", function () {
      if (window.innerWidth > 820) window.closeNav();
    });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", ready);
  else ready();
})();
