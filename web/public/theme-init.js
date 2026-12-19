// Sets the theme class on <html> before the first paint, so a dark-mode user never sees a white
// flash. Loaded as an external file because the Content-Security-Policy forbids inline scripts.
// Keep the storage key in sync with src/lib/theme.tsx.
(() => {
  var pref = "system";
  try {
    pref = window.localStorage.getItem("css.theme") || "system";
  } catch {
    // Storage blocked: fall back to the system preference.
  }
  var dark =
    pref === "dark" ||
    (pref !== "light" &&
      window.matchMedia &&
      window.matchMedia("(prefers-color-scheme: dark)").matches);
  var root = document.documentElement;
  if (dark) root.classList.add("dark");
  root.style.colorScheme = dark ? "dark" : "light";
})();
