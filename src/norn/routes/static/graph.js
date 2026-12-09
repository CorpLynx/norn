// The routing graph: cytoscape + klay layout. Camera, panning, wheel zoom, tooltips, selection
// fading and zoomed-out box labels are ported from tfroam's Graph.vue (rover-python/ui).
(function (root) {
  "use strict";

  var MAX_ZOOM = 2.2;
  var READ_ZOOM = 1; // "show in graph" never zooms in further than this
  var BOX_LABEL_BELOW = 9; // px on screen: below this, compound titles are drawn as HTML labels
  var LABEL_H = 17;

  // Rough text width in px (no canvas measuring), used to size table and gateway boxes.
  function textWidth(s, px) {
    return Math.ceil(String(s).length * px * 0.62);
  }

  // Snapshot model -> cytoscape elements. Groups and devices are compound parents of their tables; gateways sit
  // inside their parent when it exists; edges whose ends are not drawn are skipped.
  function elements(m) {
    var els = [];
    var ids = {};
    function add(el) {
      ids[el.data.id] = true;
      els.push(el);
    }
    Object.keys(m.groups).forEach(function (id) {
      add({ data: { id: id, label: m.groups[id].name, type: "group" }, classes: "group" });
    });
    // Devices with no group (routers, firewalls) sit at the top level.
    Object.keys(m.devices).forEach(function (id) {
      var d = m.devices[id];
      var label = d.name + (d.kind === "vpc" && d.meta && d.meta.cidrs ? "  " + d.meta.cidrs.slice(0, 2).join(", ") : "");
      add({
        data: { id: id, label: label, type: "device", platform: d.platform, kind: d.kind,
                parent: d.group && m.groups[d.group] ? d.group : undefined },
        classes: "device platform-" + d.platform + " dk-" + d.kind,
      });
    });
    m.tableList.forEach(function (t) {
      var dev = m.devices[t.device];
      var sub = t.routes.length + (t.routes.length === 1 ? " route" : " routes");
      if (t.meta && t.meta.main) sub += " · main";
      var w = Math.max(textWidth(t.name, 13), textWidth(sub, 11)) + 26;
      add({
        data: { id: t.id, label: t.name + "\n" + sub, type: "table", kind: t.kind, w: Math.max(90, w), h: 40,
                parent: dev ? t.device : undefined, platform: dev ? dev.platform : "" },
        classes: "table platform-" + (dev ? dev.platform : "x") + " tk-" + t.kind,
      });
    });
    Object.keys(m.gateways).forEach(function (id) {
      var g = m.gateways[id];
      var label = g.kind === "neighbor" ? g.name : g.kind + "\n" + g.name;
      var w = Math.max.apply(null, label.split("\n").map(function (l) { return textWidth(l, 11); })) + 20;
      add({
        data: { id: id, label: label, type: "gateway", kind: g.kind, w: Math.max(60, w),
                h: g.kind === "neighbor" ? 24 : 34, parent: g.parent && ids[g.parent] ? g.parent : undefined },
        classes: "gateway gk-" + g.kind,
      });
    });
    (m.snap.edges || []).forEach(function (e) {
      if (!ids[e.source] || !ids[e.target]) return;
      els.push({ data: { id: e.id, source: e.source, target: e.target, kind: e.kind, label: e.label || "",
                         count: e.count || 0, prefixes: e.prefixes || [] }, classes: "e-" + e.kind });
    });
    return els;
  }

  // Cytoscape styles from a palette. Interaction states come last, so they win over the base styles.
  function stylesheet(p, w) {
    w = w || 2;
    var platform = function (name) {
      return { "border-color": p[name], "background-color": p[name + "Soft"] };
    };
    return [
      { selector: "node", style: {
        "font-family": "system-ui, -apple-system, Segoe UI, Roboto, sans-serif", "font-size": 12, color: p.ink,
        "min-zoomed-font-size": 7, "overlay-opacity": 0, "text-wrap": "wrap",
      } },
      { selector: "node.group", style: {
        shape: "round-rectangle", "background-color": p.sunken, "background-opacity": 0.55, "border-width": 1,
        "border-color": p.line, label: "data(label)", "text-valign": "top", "text-halign": "center",
        "font-size": 15, "font-weight": 700, color: p.muted, "text-margin-y": -6, padding: 22,
      } },
      { selector: "node.device", style: {
        shape: "round-rectangle", "background-color": p.surface, "border-width": 1.5, "border-color": p.boxLine,
        label: "data(label)", "text-valign": "top", "text-halign": "center", "font-size": 13, "font-weight": 700,
        "text-margin-y": -4, padding: 14, color: p.ink,
      } },
      { selector: "node.device.platform-aws", style: { "border-color": p.aws } },
      { selector: "node.device.platform-panos", style: { "border-color": p.panos } },
      { selector: "node.device.platform-iosxe", style: { "border-color": p.iosxe } },
      { selector: "node.device.dk-tgw", style: { "border-style": "double", "border-width": 4 } },
      { selector: "node.table", style: {
        shape: "round-rectangle", width: "data(w)", height: "data(h)", label: "data(label)",
        "text-valign": "center", "text-halign": "center", "font-size": 12, "line-height": 1.25,
        "border-width": 2, "font-family": "ui-monospace, SF Mono, Menlo, Consolas, monospace",
      } },
      { selector: "node.table.platform-aws", style: platform("aws") },
      { selector: "node.table.platform-panos", style: platform("panos") },
      { selector: "node.table.platform-iosxe", style: platform("iosxe") },
      { selector: "node.gateway", style: {
        shape: "round-rectangle", width: "data(w)", height: "data(h)", label: "data(label)", "font-size": 10,
        "text-valign": "center", "text-halign": "center", "background-color": p.surface, "border-width": 1.5,
        "border-color": p.boxLine, color: p.muted, "line-height": 1.2,
      } },
      { selector: "node.gk-neighbor", style: { shape: "round-tag", "border-style": "dashed", "background-color": p.canvas } },
      { selector: "node.gk-igw, node.gk-eigw, node.gk-dxgw", style: { shape: "barrel" } },
      { selector: "node.gk-vpn, node.gk-vgw, node.gk-tgw-peering", style: { "border-style": "double", "border-width": 3 } },
      { selector: "edge", style: {
        width: 1.5, "line-color": p.edge, "curve-style": "bezier", opacity: 0.8, "overlay-opacity": 0,
        "target-arrow-shape": "triangle", "target-arrow-color": p.edge, "arrow-scale": 0.8,
      } },
      { selector: "edge.e-pass", style: { "line-style": "dotted", width: 1.5 } },
      { selector: "edge.e-link", style: { "line-style": "dashed", "target-arrow-shape": "none", width: 1.2, opacity: 0.6 } },

      // Interaction states: later rules win.
      { selector: "node.faded", style: { opacity: 0.28 } },
      { selector: "edge.faded", style: { opacity: 0.06 } },
      { selector: "node.match", style: { "border-color": p.match, "border-width": 4, "border-style": "solid" } },
      { selector: "node.match-default", style: { "border-color": p.match, "border-width": 2, "border-style": "dashed" } },
      { selector: "node.hover", style: { "overlay-color": p.accent, "overlay-opacity": 0.12, "overlay-padding": 6 } },
      { selector: "edge.hover-edge", style: { "line-color": p.muted, "target-arrow-color": p.muted, opacity: 1, width: 2.5 } },
      { selector: "edge.e-out", style: { "line-color": p.accent, "target-arrow-color": p.accent, opacity: 1, width: w, "z-index": 10 } },
      { selector: "edge.e-in", style: { "line-color": p.edgeIn, "target-arrow-color": p.edgeIn, opacity: 1, width: w,
                                       "line-style": "dashed", "z-index": 10 } },
      { selector: "node.on-path", style: { "border-color": p.accent, "border-width": 4, "border-style": "solid", opacity: 1 } },
      { selector: "node.path-end", style: { "background-color": p.accentSoft } },
      { selector: "edge.on-path", style: { "line-color": p.accent, "target-arrow-color": p.accent, opacity: 1,
                                          width: Math.max(3, w * 1.3), "z-index": 20, "line-style": "solid" } },
    ];
  }

  // The graph view: owns the cytoscape instance, camera, tooltips and the overlay that draws box titles when zoomed
  // out.
  function Graph(opts) {
    this.wrap = opts.wrap;
    this.labels = opts.labels;
    this.marker = opts.marker;
    this.tip = opts.tip;
    this.status = opts.status;
    this.onSelect = opts.onSelect || function () {};
    this.insets = { right: 0, bottom: 0 };
    this.selected = "";
    this.palette = opts.palette;
    this.pool = new Map();
  }

  // Build the elements, lay them out (klay; breadthfirst without it, cose if the layout throws), then fit the view. Called once, after the first paint, so the page shows
  // at once on a big snapshot.
  Graph.prototype.render = function (model) {
    var self = this;
    this.model = model;
    if (root.cytoscapeKlay && !root.__rvKlay) {
      root.cytoscape.use(root.cytoscapeKlay);
      root.__rvKlay = true;
    }
    var cy = (this.cy = root.cytoscape({
      container: this.wrap.querySelector("#cy"),
      elements: elements(model),
      style: stylesheet(this.palette),
      autounselectify: true,
      autoungrabify: true,
      boxSelectionEnabled: false,
      maxZoom: MAX_ZOOM,
      userZoomingEnabled: false,
    }));
    if (cy.nodes().empty()) {
      this.status.textContent = "Nothing to draw: no routing tables were loaded.";
      return;
    }
    try {
      cy.layout({
        name: root.cytoscapeKlay ? "klay" : "breadthfirst",
        nodeDimensionsIncludeLabels: true,
        klay: { direction: "RIGHT", spacing: 28, borderSpacing: 30, edgeRouting: "POLYLINE",
                nodePlacement: "BRANDES_KOEPF", thoroughness: 10, inLayerSpacingFactor: 1.2 },
      }).run();
    } catch (e) {
      cy.layout({ name: "cose", animate: false, nodeDimensionsIncludeLabels: true }).run();
    }
    this.status.textContent = "";
    this.boxes = cy.nodes().filter(function (n) { return n.isParent(); }).map(function (n) {
      return { id: n.id(), node: n, type: n.data("type"), text: n.data("label"), rank: n.ancestors().length };
    }).sort(function (a, b) { return a.rank - b.rank; });
    this.resetView();
    this.bind();
  };

  Graph.prototype.setPalette = function (p) {
    this.palette = p;
    if (this.cy) this.cy.style(stylesheet(p, this.lineWidth()));
  };

  Graph.prototype.lineWidth = function () {
    if (!this.cy) return 2;
    return Math.max(2, Math.min(14, 2.5 / this.cy.zoom()));
  };

  // Wire up cytoscape events: hover, tap to select, pan and zoom.
  Graph.prototype.bind = function () {
    var self = this, cy = this.cy;
    var lastTap = { id: "", at: 0 };
    cy.on("tap", function (ev) {
      var n = ev.target;
      if (n === cy || !n.isNode || !n.isNode()) return self.onSelect("");
      self.hideTip();
      var now = Date.now();
      var dbl = lastTap.id === n.id() && now - lastTap.at < 350;
      lastTap = { id: n.id(), at: now };
      if (dbl) return self.zoomTo(n.id());
      if (n.data("type") === "group") return self.onSelect("");
      self.onSelect(n.id());
    });
    cy.on("mouseover", "node", function (ev) {
      var n = ev.target;
      if (n.data("type") === "group") return;
      self.clearHover();
      self.hovered = n.union(n.connectedEdges());
      n.addClass("hover");
      n.connectedEdges().addClass("hover-edge");
      self.showTip(n, ev.renderedPosition);
    });
    cy.on("mouseover", "edge", function (ev) {
      var e = ev.target;
      self.clearHover();
      self.hovered = e;
      e.addClass("hover-edge");
      self.showEdgeTip(e, ev.renderedPosition);
    });
    cy.on("mousemove", "node, edge", function (ev) {
      if (!self.tip.hidden) self.placeTip(ev.renderedPosition);
    });
    cy.on("mouseout", "node, edge", function () {
      self.clearHover();
      self.hideTip();
    });
    cy.on("viewport resize", function () { self.scheduleOverlay(); });
    cy.on("zoom", function () {
      clearTimeout(self.lineTimer);
      self.lineTimer = setTimeout(function () { self.cy.style(stylesheet(self.palette, self.lineWidth())); }, 140);
    });

    this.wrap.addEventListener("wheel", function (e) { self.onWheel(e); }, { passive: false, capture: true });
    this.wrap.addEventListener("pointerdown", function (e) { self.onPointerDown(e); }, true);
    this.wrap.addEventListener("keydown", function (e) { self.onKey(e); });
    this.wrap.addEventListener("mouseleave", function () { self.hideTip(); });
    this.wrap.querySelectorAll("[data-zoom]").forEach(function (b) {
      b.addEventListener("click", function () {
        var z = b.getAttribute("data-zoom");
        if (z === "in") self.zoomBy(1.4);
        else if (z === "out") self.zoomBy(1 / 1.4);
        else self.fit();
      });
    });
    if (root.ResizeObserver) new ResizeObserver(function () { cy.resize(); self.scheduleOverlay(); }).observe(this.wrap);
  };

  Graph.prototype.clearHover = function () {
    if (this.hovered) {
      this.hovered.removeClass("hover hover-edge");
      this.hovered = null;
    }
  };

  Graph.prototype.showTip = function (n, pos) {
    var m = this.model, id = n.id(), title = "", meta = "";
    var t = m.tables[id], g = m.gateways[id], d = m.devices[id];
    if (t) {
      var dev = m.devices[t.device];
      title = t.name;
      meta = t.kind.replace(/-/g, " ") + " on " + (dev ? dev.name : t.device) + " · " + t.routes.length + " routes";
    } else if (g) {
      title = g.name;
      meta = g.kind + ((m.incoming[id] || []).length ? " · " + m.incoming[id].length + " routes point here" : "");
    } else if (d) {
      title = d.name;
      meta = d.platform + " " + d.kind + " · " + d.tables.length + " tables · double-click to zoom";
    } else {
      title = n.data("label");
      meta = "double-click to zoom";
    }
    this.fillTip(title, meta, pos);
  };

  Graph.prototype.showEdgeTip = function (e, pos) {
    var kind = e.data("kind");
    var title = kind === "link" ? "shared subnet " + e.data("label")
      : kind === "pass" ? "continues into " + root.RVRouting.nameOf(this.model, e.data("target"))
      : e.data("count") + (e.data("count") === 1 ? " route: " : " routes: ") + e.data("prefixes").slice(0, 6).join(", ")
        + (e.data("count") > 6 ? ", …" : "");
    var meta = root.RVRouting.nameOf(this.model, e.data("source")) + " → " + root.RVRouting.nameOf(this.model, e.data("target"));
    this.fillTip(title, meta, pos);
  };

  Graph.prototype.fillTip = function (title, meta, pos) {
    this.tip.textContent = "";
    var b = document.createElement("b");
    b.textContent = title;
    var s = document.createElement("span");
    s.textContent = meta;
    this.tip.appendChild(b);
    this.tip.appendChild(s);
    this.tip.hidden = false;
    this.placeTip(pos);
  };

  Graph.prototype.placeTip = function (pos) {
    var maxX = Math.max(8, this.wrap.clientWidth - 350);
    var x = Math.min(pos.x + 14, maxX);
    var y = pos.y + 18 > this.wrap.clientHeight - 56 ? pos.y - 52 : pos.y + 18;
    this.tip.style.transform = "translate(" + x + "px," + y + "px)";
  };

  Graph.prototype.hideTip = function () {
    this.tip.hidden = true;
  };

  // ---- highlighting -----------------------------------------------------------------------
  // Mark a node as selected and fade what is not connected to it; incoming and outgoing edges get their own styles.
  Graph.prototype.select = function (id) {
    var cy = this.cy;
    if (!cy) return;
    this.selected = id || "";
    var self = this;
    cy.batch(function () {
      cy.elements().removeClass("faded e-out e-in");
      if (self.path) return; // a trace keeps its own fading
      var n = id ? cy.getElementById(id) : cy.collection();
      if (n.empty()) return;
      var members = n.isParent() ? n.descendants().union(n) : n;
      var out = members.outgoers(), inc = members.incomers();
      var near = members.union(out.nodes()).union(inc.nodes());
      var keep = near.union(near.ancestors());
      cy.nodes().difference(keep).filter(function (x) { return x.data("type") !== "group"; }).addClass("faded");
      cy.edges().difference(members.connectedEdges()).addClass("faded");
      out.edges().addClass("e-out");
      inc.edges().addClass("e-in");
    });
    this.scheduleOverlay();
  };

  // Highlight the tables a search or lookup found: strong (a real match) and weak (a default route or a cover).
  Graph.prototype.setMatches = function (strong, weak) {
    var cy = this.cy;
    if (!cy) return;
    cy.batch(function () {
      cy.nodes(".match, .match-default").removeClass("match match-default");
      (weak || []).forEach(function (id) { cy.getElementById(id).addClass("match-default"); });
      (strong || []).forEach(function (id) { cy.getElementById(id).removeClass("match-default").addClass("match"); });
    });
  };

  // A route walk: the nodes it visits, in order, and the edges between consecutive ones, drawn on each path and the
  // rest faded. null clears it.
  Graph.prototype.setPath = function (paths) {
    var cy = this.cy;
    if (!cy) return;
    var self = this;
    this.path = paths && paths.length ? paths : null;
    cy.batch(function () {
      cy.elements().removeClass("on-path path-end faded e-out e-in");
      if (!self.path) return;
      var nodes = cy.collection(), edges = cy.collection();
      self.path.forEach(function (p) {
        for (var i = 0; i < p.steps.length; i++) {
          var n = cy.getElementById(p.steps[i].node);
          nodes = nodes.union(n);
          if (i > 0) {
            var prev = cy.getElementById(p.steps[i - 1].node);
            edges = edges.union(prev.edgesTo(n)).union(n.edgesTo(prev).filter(".e-link"));
          }
        }
        var last = p.steps.length ? cy.getElementById(p.steps[p.steps.length - 1].node) : null;
        if (last) last.addClass("path-end");
      });
      var keep = nodes.union(nodes.ancestors());
      cy.nodes().difference(keep).filter(function (x) { return x.data("type") !== "group"; }).addClass("faded");
      cy.edges().difference(edges).addClass("faded");
      nodes.addClass("on-path");
      edges.addClass("on-path");
    });
    if (!this.path) this.select(this.selected);
  };

  Graph.prototype.framePath = function () {
    if (!this.path || !this.cy) return;
    var cy = this.cy, col = cy.collection();
    this.path.forEach(function (p) { p.steps.forEach(function (s) { col = col.union(cy.getElementById(s.node)); }); });
    if (col.nonempty()) this.frame(col.boundingBox(), READ_ZOOM, true);
  };

  // ---- camera ------------------------------------------------------------------------------
  Graph.prototype.viewSize = function () {
    var cy = this.cy;
    var r = this.insets.right < cy.width() - 240 ? this.insets.right : 0;
    var b = this.insets.bottom < cy.height() - 160 ? this.insets.bottom : 0;
    return { w: cy.width() - r, h: cy.height() - b };
  };

  Graph.prototype.moveCamera = function (zoom, pan, animate) {
    var cy = this.cy;
    cy.stop();
    if (animate && !root.RVTheme.reducedMotion()) cy.animate({ zoom: zoom, pan: pan }, { duration: 220, easing: "ease-out-cubic" });
    else cy.viewport({ zoom: zoom, pan: pan });
  };

  // Move the camera to show a bounding box, within the zoom limits and the room the detail panel leaves free
  // (insets).
  Graph.prototype.frame = function (bb, maxZoom, animate) {
    var cy = this.cy, v = this.viewSize(), pad = 32;
    var h = v.h - (this.insets.bottom ? 0 : 44); // keep clear of the key along the bottom
    var z = Math.min((v.w - 2 * pad) / Math.max(bb.w, 1), (h - 2 * pad) / Math.max(bb.h, 1));
    z = Math.max(cy.minZoom(), Math.min(z, maxZoom));
    this.moveCamera(z, { x: v.w / 2 - z * (bb.x1 + bb.w / 2), y: h / 2 - z * (bb.y1 + bb.h / 2) }, animate);
  };

  Graph.prototype.resetView = function () {
    var cy = this.cy;
    cy.resize();
    cy.minZoom(1e-50);
    this.frame(cy.elements().boundingBox(), 1.2, false);
    cy.minZoom(cy.zoom() * 0.5);
    this.scheduleOverlay();
  };

  Graph.prototype.fit = function () {
    if (this.cy) this.frame(this.cy.elements().boundingBox(), 1.2, true);
  };

  Graph.prototype.zoomBy = function (f, at) {
    var cy = this.cy;
    if (!cy) return;
    var v = this.viewSize();
    cy.stop();
    cy.zoom({ level: Math.max(cy.minZoom(), Math.min(cy.maxZoom(), cy.zoom() * f)), renderedPosition: at || { x: v.w / 2, y: v.h / 2 } });
  };

  Graph.prototype.zoomTo = function (id) {
    var n = this.cy && id ? this.cy.getElementById(id) : null;
    if (!n || n.empty()) return;
    this.frame(n.boundingBox({ includeLabels: false }), READ_ZOOM, true);
  };

  // Selection from the list or search: move only if the node is not readable where it is.
  // Bring a node into view without zooming in further than READ_ZOOM.
  Graph.prototype.reveal = function (id) {
    var cy = this.cy;
    var n = cy && id ? cy.getElementById(id) : null;
    if (!n || n.empty()) return;
    var bb = n.renderedBoundingBox({ includeLabels: false });
    var v = this.viewSize();
    var visible = bb.x1 >= 0 && bb.y1 >= 0 && bb.x2 <= v.w && bb.y2 <= v.h;
    if (!visible || cy.zoom() * 12 < 9) this.zoomTo(id);
  };

  // Wheel zoom around the pointer.
  Graph.prototype.onWheel = function (e) {
    if (!this.cy) return;
    // About 1.2x per mouse notch, proportional on trackpads; pinch arrives as ctrl+wheel.
    e.preventDefault();
    e.stopPropagation();
    var dy = e.deltaY;
    if (e.deltaMode === 1) dy *= 33;
    else if (e.deltaMode === 2) dy *= 400;
    var pinch = e.ctrlKey || e.metaKey;
    var step = Math.max(-60, Math.min(60, dy)) * (pinch ? 0.012 : 0.003);
    var rect = this.wrap.getBoundingClientRect();
    this.zoomBy(Math.exp(-step), { x: e.clientX - rect.left, y: e.clientY - rect.top });
  };

  // Mouse drags pan from anywhere, including inside the boxes (cytoscape alone will not pan a drag
  // that starts on a compound node). A press that moves less than 4px stays a click.
  // Pan by dragging from anywhere on the canvas (mouse; touch uses cytoscape's own panning). A drag under 4 px is a click.
  Graph.prototype.onPointerDown = function (e) {
    var cy = this.cy, self = this;
    if (!cy) return;
    var touch = e.pointerType === "touch";
    cy.userPanningEnabled(touch);
    if (touch || e.button !== 0 || this.drag) return;
    if (e.target.closest && e.target.closest(".graph-controls")) return;
    this.drag = { id: e.pointerId, x: e.clientX, y: e.clientY, moved: false };
    var move = function (ev) {
      var d = self.drag;
      if (!d || ev.pointerId !== d.id) return;
      var dx = ev.clientX - d.x, dy = ev.clientY - d.y;
      if (!d.moved) {
        if (dx * dx + dy * dy < 16) return;
        d.moved = true;
        self.wrap.classList.add("is-panning");
        self.clearHover();
        self.hideTip();
        cy.stop();
      }
      d.x = ev.clientX;
      d.y = ev.clientY;
      cy.panBy({ x: dx, y: dy });
    };
    var up = function (ev) {
      if (!self.drag || ev.pointerId !== self.drag.id) return;
      self.drag = null;
      window.removeEventListener("pointermove", move, true);
      window.removeEventListener("pointerup", up, true);
      window.removeEventListener("pointercancel", up, true);
      self.wrap.classList.remove("is-panning");
    };
    window.addEventListener("pointermove", move, true);
    window.addEventListener("pointerup", up, true);
    window.addEventListener("pointercancel", up, true);
  };

  // Keyboard: arrows pan, plus and minus zoom, 0 fits the whole graph.
  Graph.prototype.onKey = function (e) {
    if (e.target !== this.wrap || e.ctrlKey || e.metaKey || e.altKey || !this.cy) return;
    var step = e.shiftKey ? 240 : 80, self = this;
    var actions = {
      ArrowLeft: function () { self.cy.panBy({ x: step, y: 0 }); },
      ArrowRight: function () { self.cy.panBy({ x: -step, y: 0 }); },
      ArrowUp: function () { self.cy.panBy({ x: 0, y: step }); },
      ArrowDown: function () { self.cy.panBy({ x: 0, y: -step }); },
      "+": function () { self.zoomBy(1.4); },
      "=": function () { self.zoomBy(1.4); },
      "-": function () { self.zoomBy(1 / 1.4); },
      _: function () { self.zoomBy(1 / 1.4); },
      0: function () { self.fit(); },
    };
    if (actions[e.key]) {
      e.preventDefault();
      actions[e.key]();
    }
  };

  // ---- HTML overlay: box titles when zoomed out, and the selection ring -----------------------
  Graph.prototype.scheduleOverlay = function () {
    var self = this;
    if (this.overlayFrame) return;
    this.overlayFrame = requestAnimationFrame(function () {
      self.overlayFrame = 0;
      self.drawOverlay();
    });
  };

  // Draw box titles as HTML labels when the box is too small on screen for cytoscape's own text (BOX_LABEL_BELOW).
  Graph.prototype.drawOverlay = function () {
    var cy = this.cy, layer = this.labels, pool = this.pool;
    if (!cy || !this.boxes) return;
    var used = new Set();
    var far = cy.zoom() * 13 < BOX_LABEL_BELOW;
    var w = cy.width(), h = cy.height();
    if (far !== this.far) {
      this.far = far;
      var boxes = this.boxes;
      cy.batch(function () {
        boxes.forEach(function (b) { b.node.style("text-opacity", far ? 0 : 1); });
      });
    }
    if (far) {
      var placed = [];
      this.boxes.forEach(function (box) {
        var bb = box.node.renderedBoundingBox({ includeLabels: false });
        if (bb.w < 56 || bb.h < 18 || bb.x2 < 0 || bb.y2 < 0 || bb.x1 > w || bb.y1 > h) return;
        var width = Math.min(Math.round(bb.w), Math.ceil(box.text.length * 6.7) + 12);
        var x = Math.round(bb.x1), y = Math.round(bb.y1);
        var hits = placed.some(function (r) { return x < r.x2 && x + width > r.x1 && y < r.y2 && y + LABEL_H > r.y1; });
        if (hits) return;
        placed.push({ x1: x, y1: y, x2: x + width, y2: y + LABEL_H });
        var el = pool.get(box.id);
        if (!el) {
          el = document.createElement("span");
          el.className = "graph-label graph-label-" + box.type;
          el.textContent = box.text;
          pool.set(box.id, el);
        }
        if (!el.parentNode) layer.appendChild(el);
        el.style.transform = "translate(" + x + "px," + y + "px)";
        el.style.maxWidth = width + "px";
        used.add(box.id);
      });
    }
    pool.forEach(function (el, id) {
      if (!used.has(id) && el.parentNode) layer.removeChild(el);
    });
    var sel = this.selected ? cy.getElementById(this.selected) : null;
    if (!sel || sel.empty()) {
      this.marker.style.display = "none";
      return;
    }
    var b = sel.renderedBoundingBox({ includeLabels: false });
    var mw = Math.round(Math.max(b.w + 8, 18)), mh = Math.round(Math.max(b.h + 8, 18));
    this.marker.style.display = "block";
    this.marker.style.width = mw + "px";
    this.marker.style.height = mh + "px";
    this.marker.style.transform = "translate(" + Math.round(b.x1 + b.w / 2 - mw / 2) + "px," + Math.round(b.y1 + b.h / 2 - mh / 2) + "px)";
  };

  root.RVGraph = Graph;
})(window);
