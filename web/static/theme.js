// Light/dark toggle. Loaded as a classic script in <head> so a saved choice
// applies before the page renders (no inline scripts under the strict CSP).
// Without a saved choice the page follows the system setting.
(() => {
  "use strict";
  const KEY = "ephemshare-theme";
  const root = document.documentElement;
  const dark = window.matchMedia("(prefers-color-scheme: dark)");

  function saved() {
    try {
      const v = localStorage.getItem(KEY);
      return v === "light" || v === "dark" ? v : null;
    } catch {
      return null; // storage blocked: follow the system setting
    }
  }

  function current() {
    return saved() || (dark.matches ? "dark" : "light");
  }

  const initial = saved();
  if (initial) root.dataset.theme = initial;

  function sync(btn) {
    const isDark = current() === "dark";
    btn.setAttribute("aria-pressed", String(isDark));
    btn.title = isDark ? "Switch to light mode" : "Switch to dark mode";
  }

  document.addEventListener("DOMContentLoaded", () => {
    const btn = document.getElementById("theme-toggle");
    if (!btn) return;
    sync(btn);
    btn.hidden = false;
    btn.addEventListener("click", () => {
      const next = current() === "dark" ? "light" : "dark";
      root.dataset.theme = next;
      try {
        localStorage.setItem(KEY, next);
      } catch {
        /* not persisted; still applies to this page */
      }
      sync(btn);
    });
    dark.addEventListener("change", () => sync(btn));
  });
})();
