// Colour tokens for the page (CSS custom properties) and the graph canvas (cytoscape stylesheet), so the two
// cannot drift apart.
(function (root) {
  "use strict";

  // Norn's design guide (docs/design-guide.md): neutral chrome, blue for what you can act on and for neutral
  // information (a route walk, a lookup), and the status colours reserved for verdicts, which this page never shows.
  // Device boxes keep pale platform tints only. The canvas is paper: light in both themes (apply() returns LIGHT).
  // The palette. Blue is for what you can act on and for neutral information; status colours are not used here.
  var LIGHT = {
    canvas: "#e9ecea", paper: "#eef1ef", surface: "#fbfcfb", sunken: "#eff2f0", line: "#d3d9d5", lineSoft: "#e3e8e5",
    ink: "#161a19", muted: "#56605c", faint: "#7d8783",
    accent: "#2f5bd8", accentSoft: "#e6ecfd", onAccent: "#ffffff",
    none: "#7d8783", boxLine: "#b4bdb8", edge: "#9aa49f", edgeIn: "#56605c",
    match: "#2f5bd8", matchSoft: "#e6ecfd", warnText: "#8a5a00",
    aws: "#8a948f", awsSoft: "#fbf1e6",
    panos: "#8a948f", panosSoft: "#eef3f1",
    iosxe: "#8a948f", iosxeSoft: "#eef1f7",
    proto: "#56605c", protoSoft: "#eff2f0",
    shadow: "0 1px 2px rgba(22, 26, 25, 0.08), 0 6px 20px rgba(22, 26, 25, 0.10)",
  };
  // Both themes. The dark one keeps LIGHT's paper values on purpose: the graph canvas is light in both.
  var PALETTES = {
    light: LIGHT,
    dark: {
      canvas: "#0f1211", paper: LIGHT.paper, surface: "#171b1a", sunken: "#1f2423", line: "#2a312f", lineSoft: "#232927",
      ink: "#e8ecea", muted: "#9da8a4", faint: "#6f7a76",
      accent: "#9db7ff", accentSoft: "#1f2a4a", onAccent: "#121514",
      none: "#6f7a76", boxLine: "#414b48", edge: "#414b48", edgeIn: "#9da8a4",
      match: "#9db7ff", matchSoft: "#1f2a4a", warnText: "#fbbf24",
      aws: "#9da8a4", awsSoft: "#2a2520",
      panos: "#9da8a4", panosSoft: "#1f2624",
      iosxe: "#9da8a4", iosxeSoft: "#1f232b",
      proto: "#9da8a4", protoSoft: "#1f2423",
      shadow: "0 8px 28px rgba(0, 0, 0, 0.5), 0 1px 3px rgba(0, 0, 0, 0.4)",
    },
  };

  var MODES = ["auto", "light", "dark"];
  // The choice lasts for this page view only: Norn pages use no storage APIs (design guide).
  var chosen = "auto";

  // The operating system's choice, read from prefers-color-scheme.
  function systemTheme() {
    return root.matchMedia && root.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  function savedMode() {
    return chosen;
  }
  function saveMode(mode) {
    chosen = MODES.indexOf(mode) >= 0 ? mode : "auto";
  }
  function nextMode(mode) {
    return MODES[(MODES.indexOf(mode) + 1) % MODES.length];
  }
  // "auto" becomes the system theme; light and dark pass through.
  function resolve(mode) {
    return mode === "auto" ? systemTheme() : mode;
  }
  // Writes the theme's palette to :root as --c-<token>, and returns the canvas palette, which is always LIGHT.
  function apply(theme) {
    var palette = PALETTES[theme];
    var el = document.documentElement;
    el.setAttribute("data-theme", theme);
    var css = function (name) { return name.replace(/[A-Z]/g, function (c) { return "-" + c.toLowerCase(); }); };
    Object.keys(palette).forEach(function (name) {
      el.style.setProperty("--c-" + css(name), palette[name]);
      el.style.setProperty("--p-" + css(name), LIGHT[name]);  // the paper canvas and what floats on it (app.css .graph)
    });
    return LIGHT;
  }
  function onSystemChange(callback) {
    if (!root.matchMedia) return;
    var q = root.matchMedia("(prefers-color-scheme: dark)");
    if (q.addEventListener) q.addEventListener("change", callback);
    else if (q.addListener) q.addListener(callback);
  }
  function reducedMotion() {
    return !!(root.matchMedia && root.matchMedia("(prefers-reduced-motion: reduce)").matches);
  }

  root.RVTheme = {
    PALETTES: PALETTES, savedMode: savedMode, saveMode: saveMode, nextMode: nextMode,
    resolve: resolve, apply: apply, onSystemChange: onSystemChange, reducedMotion: reducedMotion,
  };
})(typeof window !== "undefined" ? window : globalThis);
