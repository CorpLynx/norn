// The page: list and search on the left, graph in the middle, details on the right.
// Every value from the snapshot came from a device or an API: it only ever reaches the page as text
// (textContent / createTextNode), never as HTML.
(function () {
  "use strict";
  var R = window.RVRouting, T = window.RVTheme;
  var NARROW = 900;

  var $ = function (id) { return document.getElementById(id); };
  // Make a DOM element. Text always goes in through textContent or text nodes, never as HTML; this is what keeps
  // device-supplied names from running as markup.
  function h(tag, attrs, children) {
    var el = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v == null || v === false) return;
        if (k === "class") el.className = v;
        else if (k === "text") el.textContent = v;
        else if (k.slice(0, 2) === "on") el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? "" : v);
      });
    }
    (children || []).forEach(function (c) {
      if (c == null || c === false) return;
      el.appendChild(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c);
    });
    return el;
  }

  // The snapshot is embedded in the page as JSON (render.py); everything below reads it through RVRouting's model.
  var snap = JSON.parse($("snapshot").textContent);
  var model = R.prepare(snap);
  // All page state: the search, the selection and the current route walk. It is mirrored into the URL hash
  // (saveHash/loadHash).
  var state = { query: "", q: { kind: "empty" }, selected: "", trace: null, traceIp: "", traceFrom: "",
                mode: T.savedMode(), open: {} };
  var palette = T.apply(T.resolve(state.mode));
  var app = $("app");

  // ---- header -----------------------------------------------------------------------------------
  $("title").textContent = snap.title || "";
  $("title").title = snap.title || "";
  // A page is as old as its oldest table: with captures from different times, the header says so.
  var times = (snap.sources || []).map(function (s) { return s.collected; }).filter(Boolean);
  var spread = times.some(function (t) { return t !== times[0]; });
  $("stamp").textContent = !snap.generated ? "collection time not recorded" :
    (spread ? "oldest capture " : "collected ") + when(snap.generated) +
    (times.length < (snap.sources || []).length ? " (some captures have no time)" : "");
  document.title = (snap.title ? snap.title + " | " : "") + "Norn routes";

  // ---- graph ------------------------------------------------------------------------------------
  var graph = new window.RVGraph({
    wrap: $("graph"), labels: $("graph-labels"), marker: $("graph-marker"), tip: $("graph-tip"),
    status: $("graph-status"), palette: palette,
    onSelect: function (id) { select(id, { from: "graph" }); },
  });

  // The platform (aws, panos, iosxe) of a table or device id.
  function platformOf(id) {
    var t = model.tables[id], d = model.devices[id];
    if (t) d = model.devices[t.device];
    if (d) return d.platform;
    return "";
  }
  var PLATFORM_LABEL = { aws: "AWS", panos: "PA", iosxe: "XE" };
  var HOST_CHIP = { instance: "EC2", nlb: "NLB", alb: "ALB", gwlb: "GWLB", elb: "ELB", "gwlb-endpoint": "GWLBe", vpce: "EP",
                    nat: "NAT", lambda: "λ", rds: "RDS", "tgw-attachment": "TGW", resolver: "DNS", eni: "ENI" };
  // Hosts are not drawn: selecting one shows its route table, or its VPC.
  function graphNode(id) {
    if (model.hosts[id]) return model.hosts[id].table || model.hosts[id].device;
    return id;
  }
  function known(id) {
    return !!(id && (model.tables[id] || model.gateways[id] || model.devices[id] || model.groups[id] || model.hosts[id]));
  }
  // The small badge before a name in a list: platform, host kind or gateway.
  function chip(id) {
    var x = model.hosts[id];
    if (x) return h("span", { class: "chip chip-host", text: HOST_CHIP[x.kind] || "ENI", title: R.HOST_KINDS[x.kind] || x.kind });
    if (model.gateways[id]) return h("span", { class: "chip chip-gw", text: "gw", title: model.gateways[id].kind });
    if (model.groups[id]) return h("span", { class: "chip chip-group", text: "AWS" });
    var p = platformOf(id);
    return h("span", { class: "chip chip-" + p, text: PLATFORM_LABEL[p] || "?", title: p });
  }
  function nameOf(id) { return R.nameOf(model, id); }
  // ISO time -> "YYYY-MM-DD HH:MM:SS UTC" text for display.
  function when(iso) {
    return iso ? String(iso).replace("T", " ").replace(/\.\d+/, "").replace(/\+00:00$|Z$/, " UTC") : "";
  }
  // A short second line for a list row: the device a table is on, a gateway's kind, a host's address.
  function where(id) {
    var t = model.tables[id];
    if (t) {
      var d = model.devices[t.device];
      return d ? d.name : "";
    }
    var g = model.gateways[id];
    if (g) return g.kind;
    var dv = model.devices[id];
    if (dv) return dv.platform + " " + dv.kind;
    var x = model.hosts[id];
    return x ? x.ips[0] || x.kind : "";
  }

  // ---- side panel ------------------------------------------------------------------------------
  // One clickable list row; clicking selects it and reveals it in the graph.
  function rowFor(id, detail, sub) {
    var r = h("button", { type: "button", class: "row" + (detail ? " row-2" : "") + (id === state.selected ? " is-selected" : ""),
                          role: "listitem", "data-id": id, onclick: function () { select(id, { from: "list" }); } });
    if (detail) {
      r.appendChild(h("span", { class: "row-line" }, [chip(id), h("span", { class: "row-main", text: nameOf(id) }),
                                                      sub ? h("span", { class: "row-sub", text: sub }) : null]));
      r.appendChild(h("span", { class: "row-detail", text: detail, title: detail }));
    } else {
      r.appendChild(chip(id));
      r.appendChild(h("span", { class: "row-main", text: nameOf(id), title: nameOf(id) }));
      if (sub) r.appendChild(h("span", { class: "row-sub", text: sub }));
    }
    return r;
  }

  // A collapsible group in the table list (account and region, then device).
  function tree(id, label, kids, sub) {
    var closed = state.open[id] === false;
    var g = h("div", { class: "tree-group" + (closed ? " is-closed" : "") });
    var head = h("button", { type: "button", class: "row", "aria-expanded": closed ? "false" : "true",
      onclick: function () {
        state.open[id] = g.classList.toggle("is-closed") ? false : true;
        head.setAttribute("aria-expanded", g.classList.contains("is-closed") ? "false" : "true");
      } }, [h("span", { class: "tree-caret", text: "▾" }), chip(id), h("span", { class: "row-main", text: label }),
            sub ? h("span", { class: "row-sub", text: sub }) : null]);
    g.appendChild(head);
    g.appendChild(h("div", { class: "tree-children" }, kids));
    return g;
  }

  function routeCount(t) { return t.routes.length + ""; }

  // The default left panel: groups, devices and their tables.
  function renderTree(body) {
    var devicesByGroup = {};
    Object.keys(model.devices).forEach(function (id) {
      var d = model.devices[id];
      var g = d.group && model.groups[d.group] ? d.group : "";
      (devicesByGroup[g] = devicesByGroup[g] || []).push(d);
    });
    function deviceNode(d) {
      var kids = d.tables.map(function (tid) { return rowFor(tid, "", routeCount(model.tables[tid])); });
      Object.keys(model.gateways).forEach(function (gid) {
        if (model.gateways[gid].parent === d.id && model.gateways[gid].kind !== "neighbor") kids.push(rowFor(gid, "", model.gateways[gid].kind));
      });
      return tree(d.id, d.name, kids, d.kind);
    }
    var on = (devicesByGroup[""] || []).sort(byName);
    if (on.length) {
      body.appendChild(h("div", { class: "section-title", text: "Routers and firewalls" }));
      on.forEach(function (d) { body.appendChild(deviceNode(d)); });
    }
    var groups = Object.keys(model.groups).sort();
    if (groups.length) body.appendChild(h("div", { class: "section-title", text: "AWS" }));
    groups.forEach(function (gid) {
      var devs = (devicesByGroup[gid] || []).sort(function (a, b) {
        return (a.kind === "tgw" ? 0 : 1) - (b.kind === "tgw" ? 0 : 1) || byName(a, b);
      });
      body.appendChild(tree(gid, model.groups[gid].name, devs.map(deviceNode), devs.length + ""));
    });
    var nbrs = Object.keys(model.gateways).filter(function (g) { return model.gateways[g].kind === "neighbor"; });
    if (nbrs.length) {
      body.appendChild(h("div", { class: "section-title", text: "Next hops outside the collection" }));
      nbrs.sort().forEach(function (g) { body.appendChild(rowFor(g, "", (model.incoming[g] || []).length + "")); });
    }
    if (!Object.keys(model.devices).length) body.appendChild(h("p", { class: "empty", text: "No captures were loaded." }));
  }
  function byName(a, b) { return a.name.localeCompare(b.name); }

  // One route as a single line of text: prefix, protocol and next hops with where they lead.
  function routeLine(r) {
    var hop = r.next_hops.map(function (x) { return R.describeHop(x) + (x.to ? " → " + nameOf(x.to) : ""); }).join(" | ");
    return r.prefix + "  " + r.protocol + "  " + hop;
  }

  // Left panel for an IP in the search box: every table's answer, most specific first, tables with only a default
  // route apart. Matched tables are highlighted in the graph.
  function renderLookup(body, head) {
    var ip = state.q.ip;
    var res = R.lookupAll(model, ip);
    var specific = res.filter(function (x) { return x.prefixlen > 0; });
    var dflt = res.filter(function (x) { return x.prefixlen === 0; });
    var none = model.tableList.length - res.length;
    head.appendChild(h("span", null, ["Lookup ", h("strong", { class: "mono", text: state.q.text }), ": ",
      specific.length + " specific, " + dflt.length + " default only, " + none + " no route. ",
      state.selected && model.tables[graphNode(state.selected)] ? "Enter walks from the selection." : "Select a table or host to walk from it."]));
    var owners = model.hostsAt[state.q.text] || [];
    if (owners.length) {
      body.appendChild(h("div", { class: "section-title", text: "This address" }));
      owners.forEach(function (x) {
        body.appendChild(rowFor(x.id, R.hostText(x) + (x.subnets && x.subnets[0] ? " · " + x.subnets[0] : ""), nameOf(x.device)));
      });
    }
    if (specific.length) body.appendChild(h("div", { class: "section-title", text: "Most specific first" }));
    specific.forEach(function (x) { body.appendChild(rowFor(x.table, x.routes.map(routeLine).join(" ; "), where(x.table))); });
    if (dflt.length) body.appendChild(h("div", { class: "section-title", text: "Only a default route" }));
    dflt.forEach(function (x) { body.appendChild(rowFor(x.table, x.routes.map(routeLine).join(" ; "), where(x.table))); });
    if (!res.length) body.appendChild(h("p", { class: "empty", text: "No table has a route to this address." }));
    graph.setMatches(specific.map(function (x) { return x.table; }), dflt.map(function (x) { return x.table; }));
  }

  // Left panel for a prefix: routes equal to it, inside it and covering it.
  function renderPrefix(body, head) {
    var res = R.prefixSearch(model, state.q.prefix);
    head.appendChild(h("span", null, ["Prefix ", h("strong", { class: "mono", text: state.q.text }), ": " + res.total + " routes"]));
    [["exact", "Exactly this prefix"], ["within", "More specific, inside it"], ["covering", "Covering it"]].forEach(function (s) {
      if (!res[s[0]].length) return;
      body.appendChild(h("div", { class: "section-title", text: s[1] + " (" + res[s[0]].length + ")" }));
      res[s[0]].forEach(function (x) { body.appendChild(rowFor(x.table, routeLine(x.route), where(x.table))); });
    });
    if (!res.total) body.appendChild(h("p", { class: "empty", text: "No route equals, covers or sits inside this prefix." }));
    var strong = {}, weak = {};
    res.exact.concat(res.within).forEach(function (x) { strong[x.table] = 1; });
    res.covering.forEach(function (x) { weak[x.table] = 1; });
    graph.setMatches(Object.keys(strong), Object.keys(weak));
  }

  // Left panel for free text: matching objects and routes.
  function renderText(body, head) {
    var res = R.textSearch(model, state.q.terms);
    head.appendChild(h("span", null, [res.nodeTotal + " objects, " + res.routeTotal + " routes match"]));
    if (res.nodes.length) body.appendChild(h("div", { class: "section-title", text: "Devices, tables, gateways and hosts" }));
    res.nodes.forEach(function (id) { body.appendChild(rowFor(id, "", where(id))); });
    if (res.routes.length) body.appendChild(h("div", { class: "section-title",
      text: "Routes" + (res.routeTotal > res.routes.length ? " (first " + res.routes.length + ")" : "") }));
    res.routes.forEach(function (x) { body.appendChild(rowFor(x.table, routeLine(x.route), where(x.table))); });
    if (!res.nodes.length && !res.routes.length) body.appendChild(h("p", { class: "empty", text: "Nothing matches." }));
    var hit = {};
    res.nodes.forEach(function (id) { hit[id] = 1; });
    res.routes.forEach(function (x) { hit[x.table] = 1; });
    graph.setMatches(Object.keys(hit), []);
  }

  // Pick the left panel by what the search box holds.
  function renderSide() {
    var head = $("side-head"), body = $("side-body");
    head.textContent = "";
    body.textContent = "";
    var k = state.q.kind;
    var mode = $("mode");
    mode.hidden = k === "empty";
    mode.textContent = { ip: "IP lookup", prefix: "prefix", text: "search" }[k] || "";
    if (k === "empty") {
      graph.setMatches([], []);
      head.appendChild(h("span", null, [model.tableList.length + " routing tables, " +
        model.tableList.reduce(function (n, t) { return n + t.routes.length; }, 0) + " routes from " +
        (snap.sources || []).length + " captures"]));
      renderTree(body);
    } else if (k === "ip") renderLookup(body, head);
    else if (k === "prefix") renderPrefix(body, head);
    else renderText(body, head);
  }

  // The list of capture files and the collection warnings under the left panel.
  function renderFoot() {
    var foot = $("side-foot");
    foot.textContent = "";
    var w = snap.warnings || [];
    var src = snap.sources || [];
    if (src.length) {
      foot.appendChild(h("details", null, [h("summary", { text: src.length + " capture files" }),
        h("ul", null, src.map(function (s) { return h("li", { text: s.file + " (" + s.platform + ", " + s.device + (s.collected ? ", " + when(s.collected) : "") + ")" }); }))]));
    }
    if (w.length) {
      foot.appendChild(h("details", null, [h("summary", { text: w.length + " warnings" }),
        h("ul", null, w.map(function (x) { return h("li", { text: x }); }))]));
    }
    foot.hidden = !src.length && !w.length;
  }

  // ---- detail panel ------------------------------------------------------------------------------
  function link(id, text) {
    if (!known(id)) return document.createTextNode(text || id || "");
    return h("button", { type: "button", class: "link", text: text || nameOf(id),
                         onclick: function () { select(id, { from: "list", keepTrace: true }); } });
  }

  function kv(pairs) {
    var dl = h("dl", { class: "kv" });
    pairs.forEach(function (p) {
      if (p[1] == null || p[1] === "" || (Array.isArray(p[1]) && !p[1].length)) return;
      dl.appendChild(h("dt", { text: p[0] }));
      var v = p[1];
      dl.appendChild(h("dd", null, [v instanceof Node ? v : Array.isArray(v) ? v.join(", ") : String(v)]));
    });
    return dl;
  }

  // Security groups by name only: `norn trace run` evaluates them; a route walk cannot.
  function sgLine(names) {
    if (!names || !names.length) return null;
    return h("p", { class: "hint", text: "Security groups: " + names.join(", ") + " (not evaluated here)" });
  }

  // What a walk ended in. Not verdicts, so no verdict colours: a walk never asks a device anything.
  var OUTCOME_TEXT = { local: "local", leaves: "leaves", blackhole: "blackhole", "no-route": "no route", loop: "loop",
                       unresolved: "unresolved", limit: "stopped" };

  // The command that asks the devices whether the flow is allowed, from the host the walk started at.
  function askCommand(ip, tid) {
    var start = model.hosts[state.selected] && graphNode(state.selected) === tid ? model.hosts[state.selected] : null;
    var dst = R.parseIP(ip);
    var src = start ? start.ips.filter(function (a) { var p = R.parseIP(a); return p && dst && p.v === dst.v; })[0] : "";
    return "norn trace run -s " + (src || "SOURCE") + " -d " + ip + " -p PORT";
  }

  var HOST_ORDER = ["nlb", "alb", "gwlb", "elb", "instance", "rds", "lambda", "vpce", "gwlb-endpoint", "nat", "resolver", "tgw-attachment", "eni"];
  function hostList(list, limit) {
    var wrap = h("div");
    list.slice().sort(function (a, b) {
      return (HOST_ORDER.indexOf(a.kind) - HOST_ORDER.indexOf(b.kind)) || a.name.localeCompare(b.name);
    }).slice(0, limit || 200).forEach(function (x) {
      wrap.appendChild(h("div", { class: "host-line" }, [chip(x.id), link(x.id), h("span", { class: "hint mono", text: "  " + x.ips.join(" ") })]));
    });
    if (list.length > (limit || 200)) wrap.appendChild(h("p", { class: "hint", text: "… and " + (list.length - (limit || 200)) + " more; search to find them." }));
    return wrap;
  }

  function protoBadge(r) {
    return h("span", { class: "proto proto-" + r.protocol, text: r.protocol, title: r.code || r.protocol });
  }

  // The routes table of the detail panel, with the filter. `best` are the routes that win the current lookup, marked
  // in the table; inactive routes are shown dimmed.
  function routeTable(routes, best, filter, limit) {
    var f = (filter || "").toLowerCase().trim();
    var rows = f ? routes.filter(function (r) { return routeLine(r).toLowerCase().indexOf(f) >= 0 || (r.code || "").toLowerCase().indexOf(f) >= 0; }) : routes;
    var table = h("table", { class: "routes" });
    table.appendChild(h("thead", null, [h("tr", null, ["Prefix", "Protocol", "Next hop", "Goes to", "Pref"].map(function (x) { return h("th", { text: x }); }))]));
    var tb = h("tbody");
    rows.slice(0, limit).forEach(function (r) {
      var hop = h("td", { class: "mono" });
      var to = h("td");
      r.next_hops.forEach(function (x, i) {
        if (i) {
          hop.appendChild(h("br"));
          to.appendChild(h("br"));
        }
        hop.appendChild(document.createTextNode(R.describeHop(x)));
        if (x.to) to.appendChild(link(x.to));
        else if (x.discard) to.appendChild(h("span", { class: "state-bad", text: "dropped" }));
      });
      var pref = r.distance != null || r.metric != null ? (r.distance != null ? r.distance : "-") + "/" + (r.metric != null ? r.metric : "-") : "";
      var notes = [];
      if (!r.active) notes.push("inactive");
      if (r.state && r.state !== "active") notes.push(r.state);
      if (r.prefix_list) notes.push(r.prefix_list);
      if (r.note) notes.push(r.note);
      var cls = (r.active ? "" : "inactive") + (best.indexOf(r) >= 0 ? " best" : "");
      tb.appendChild(h("tr", { class: cls, title: notes.join(" · ") || null }, [
        h("td", { class: "mono" }, [r.prefix, notes.length ? h("div", { class: "hint", text: notes.join(" · ") }) : null]),
        h("td", null, [protoBadge(r)]), hop, to, h("td", { class: "mono", text: pref }),
      ]));
    });
    table.appendChild(tb);
    return { el: table, shown: Math.min(rows.length, limit), total: rows.length };
  }

  // The walk form and its result in the detail panel. A walk is a route reading, not a verdict, so it always ends
  // with the real trace command.
  function traceBlock(tid) {
    var wrap = h("div");
    var input = h("input", { type: "text", placeholder: "Destination IP", spellcheck: "false", "aria-label": "Destination IP to walk to",
                             value: state.trace && state.traceFrom === tid ? state.traceIp : state.q.kind === "ip" ? state.q.text : "" });
    var go = h("button", { type: "button", class: "btn btn-small", text: "Walk" });
    var run = function () {
      var ip = R.parseIP(input.value);
      if (!ip) {
        input.focus();
        input.setAttribute("aria-invalid", "true");
        return;
      }
      runTrace(R.formatIP(ip), tid);
    };
    go.addEventListener("click", run);
    input.addEventListener("keydown", function (e) { if (e.key === "Enter") run(); });
    wrap.appendChild(h("div", { class: "tools" }, [input, go,
      state.trace ? h("button", { type: "button", class: "btn btn-small btn-quiet", text: "Clear", onclick: clearTrace }) : null]));
    if (state.trace && state.traceFrom === tid) {
      state.trace.forEach(function (p, i) {
        var list = h("ol");
        p.steps.forEach(function (s) {
          var line = s.kind === "gateway" ? s.note : [s.route, s.protocol, s.via].filter(Boolean).join("  ");
          list.appendChild(h("li", null, [link(s.node), line ? h("small", { text: line }) : null]));
        });
        var arrive = null;
        var host = p.host && model.hosts[p.host];
        if (host) {
          arrive = h("div", { class: "arrive" }, [h("div", null, ["Ends at ", chip(host.id), " ", link(host.id)]),
                                                 sgLine(host.security_groups)]);
        }
        wrap.appendChild(h("div", { class: "trace-path" }, [
          h("span", { class: "result result-" + p.result, text: OUTCOME_TEXT[p.result] || p.result }), " ",
          state.trace.length > 1 ? h("span", { class: "hint", text: "path " + (i + 1) + " of " + state.trace.length + " " }) : null,
          h("div", { class: "hint", text: p.detail }), list, arrive,
        ]));
      });
      var v6 = (R.parseIP(state.traceIp) || {}).v === 6;
      wrap.appendChild(h("p", { class: "hint", text: "A route walk reads routing tables only. It does not evaluate ACLs, firewall policy, NAT, security groups or NACLs" +
        (v6 ? ", and norn trace run does not evaluate IPv6 either." : ". To ask the devices whether the flow is allowed:") }));
      if (!v6) wrap.appendChild(h("code", { class: "ask", text: askCommand(state.traceIp, tid) }));
    }
    return wrap;
  }

  // Right panel for the selected table, gateway, device, host or account/region.
  function renderDetail() {
    var panel = $("detail");
    var id = state.selected;
    var t = model.tables[id], g = model.gateways[id], d = model.devices[id], grp = model.groups[id];
    var x = model.hosts[id];
    if (!known(id)) {
      panel.hidden = true;
      $("stage").classList.remove("has-detail");
      measure();
      return;
    }
    panel.hidden = false;
    $("stage").classList.add("has-detail");
    panel.textContent = "";
    var subtitle = t ? t.kind.replace(/-/g, " ") + " on " + where(id) : g ? g.kind + " · " + g.id : d ? d.platform + " " + d.kind :
      x ? (R.HOST_KINDS[x.kind] || x.kind) + " in " + nameOf(x.device) : "AWS account and region";
    var head = h("div", { class: "detail-head" }, [chip(id),
      h("div", { class: "detail-title" }, [h("h2", { text: nameOf(id) }), h("p", { text: subtitle })]),
      h("button", { type: "button", class: "btn btn-quiet btn-small", text: "Show", title: "Show in graph", onclick: function () { graph.zoomTo(graphNode(id)); } }),
      h("button", { type: "button", class: "btn btn-quiet btn-icon", "aria-label": "Close", title: "Close (Esc)", onclick: function () { select(""); } },
        [h("span", { text: "×", "aria-hidden": "true" })])]);
    var body = h("div", { class: "detail-body" });
    panel.appendChild(head);
    panel.appendChild(body);

    if (t) {
      var m = t.meta || {};
      var dev = model.devices[t.device];
      body.appendChild(kv([
        ["Device", link(t.device)], ["Id", t.id.split(":").slice(-1)[0]],
        ["Collected", dev && dev.meta && dev.meta.collected ? when(dev.meta.collected) : "not recorded"],
        ["Account", m.account], ["Region", m.region], ["VPC", m.vpc], ["Main", m.main ? "yes" : ""],
        ["Subnets", (m.subnets || []).map(function (s) { return (s.name ? s.name + " " : "") + s.id + (s.cidr ? " " + s.cidr : "") + (s.implicit ? " (implicit)" : ""); })],
        ["Edge assoc.", m.edge_associations], ["Associations", m.associations],
        ["Propagating", m.propagating_vgws],
        ["Interfaces", (model.snap.interfaces || []).filter(function (i) { return i.table === t.id; }).map(function (i) { return i.name + " " + (i.addresses || []).join(" ") + (i.zone ? " [" + i.zone + "]" : ""); })],
        ["Platform", dev ? dev.platform : ""],
      ]));
      if (m.truncated) body.appendChild(h("p", { class: "state-bad", text: "AWS returned only the first 1000 routes of this table." }));
      body.appendChild(h("h3", { text: "Walk from this table" }));
      body.appendChild(traceBlock(t.id));
      var inSubnets = model.hostsIn[t.id] || [];
      if (inSubnets.length) {
        body.appendChild(h("h3", { text: "In its subnets (" + inSubnets.length + ")" }));
        body.appendChild(hostList(inSubnets, 60));
      }
      body.appendChild(h("h3", { text: "Routes (" + t.routes.length + ")" }));
      var best = state.q.kind === "ip" ? R.bestRoutes(t, state.q.ip) : [];
      var filter = h("input", { type: "search", placeholder: "Filter routes", "aria-label": "Filter routes" });
      var holder = h("div");
      var limit = 500;
      var draw = function () {
        holder.textContent = "";
        var res = routeTable(t.routes, best, filter.value, limit);
        holder.appendChild(res.el);
        if (res.total > res.shown) {
          holder.appendChild(h("button", { type: "button", class: "btn btn-small more", text: "Show all " + res.total,
                                           onclick: function () { limit = Infinity; draw(); } }));
        }
      };
      filter.addEventListener("input", function () { clearTimeout(filter.t); filter.t = setTimeout(draw, 80); });
      body.appendChild(h("div", { class: "tools" }, [filter]));
      body.appendChild(holder);
      draw();
      if (best.length && !(state.trace && state.traceFrom === t.id)) {
        // Bring the matching row into view.
        setTimeout(function () {
          var row = holder.querySelector("tr.best");
          if (row) row.scrollIntoView({ block: "center" });
        }, 0);
      }
    } else if (g) {
      var gm = g.meta || {};
      var pairs = [["Kind", g.kind], ["Id", g.id.replace(/^(aws:gw:|nbr:)/, "")], ["In", g.parent ? link(g.parent) : ""]];
      Object.keys(gm).forEach(function (k) {
        var v = gm[k];
        if (k === "vpns") {
          v = v.map(function (x) {
            var tunnels = (x.tunnels || []).map(function (tn) {
              return (tn.outside || "?") + (tn.inside ? " (" + tn.inside + ")" : "") + (tn.status ? " " + tn.status : "");
            });
            return x.id + " to " + (x.customer_gateway || "?") + (tunnels.length ? "; tunnels " + tunnels.join(", ") : "");
          });
        } else if (typeof v === "object" && !Array.isArray(v)) v = JSON.stringify(v);
        pairs.push([k.replace(/_/g, " "), v]);
      });
      if ((g.match_ips || []).length) pairs.push(["Far-end IPs", g.match_ips]);
      body.appendChild(kv(pairs));
      if (g.next.length) {
        body.appendChild(h("h3", { text: g.pass_through ? "Traffic continues into (the side it did not come from)" : "Traffic continues into" }));
        body.appendChild(h("div", null, g.next.map(function (n) { return h("div", null, [link(n)]); })));
      }
      var inc = model.incoming[g.id] || [];
      body.appendChild(h("h3", { text: "Routes pointing here (" + inc.length + ")" }));
      inc.slice(0, 300).forEach(function (x) {
        body.appendChild(h("div", { class: "mono hint" }, [link(x.table), "  " + x.route.prefix]));
      });
    } else if (d) {
      var dm = d.meta || {};
      body.appendChild(kv([["Platform", d.platform], ["Kind", d.kind], ["Group", d.group ? nameOf(d.group) : ""],
        ["CIDRs", dm.cidrs], ["Model", dm.model], ["Version", dm["sw-version"]], ["Serial", dm.serial],
        ["ASN", dm.asn], ["Account", dm.account], ["Region", dm.region], ["Source", d.source]]));
      body.appendChild(h("h3", { text: "Routing tables" }));
      body.appendChild(h("div", null, d.tables.map(function (tid) {
        return h("div", null, [link(tid), h("span", { class: "hint", text: "  " + model.tables[tid].routes.length + " routes" })]);
      })));
      var inVpc = model.hostsIn[d.id] || [];
      if (inVpc.length) {
        body.appendChild(h("h3", { text: "In this VPC (" + inVpc.length + ")" }));
        body.appendChild(hostList(inVpc));
      }
      var ifs = (model.snap.interfaces || []).filter(function (i) { return i.device === d.id; });
      if (ifs.length) {
        body.appendChild(h("h3", { text: "Interfaces" }));
        ifs.forEach(function (i) {
          body.appendChild(h("div", { class: "mono hint", text: i.name + "  " + (i.addresses || []).join(" ") + (i.zone ? "  [" + i.zone + "]" : "") + "  → " + nameOf(i.table) }));
        });
      }
    } else if (x) {
      var xm = x.meta || {};
      body.appendChild(kv([
        ["Kind", R.HOST_KINDS[x.kind] || x.kind], ["Addresses", x.ips], ["Public", xm.public_ips],
        ["VPC", link(x.device)], ["Subnets", x.subnets], ["Route table", x.table ? link(x.table) : ""], ["Zones", xm.zones],
        ["Instance", xm.instance], ["Type", xm.type], ["State", xm.state], ["Description", xm.description], ["ENIs", xm.enis],
      ]));
      if (x.security_groups.length) {
        body.appendChild(h("h3", { text: "Security groups (" + x.security_groups.length + ")" }));
        x.security_groups.forEach(function (g) { body.appendChild(h("div", { class: "mono", text: g })); });
        body.appendChild(h("p", { class: "hint", text: "Named only. norn trace run evaluates them; a route walk does not." }));
      }
      if (x.table && model.tables[x.table]) {
        body.appendChild(h("h3", { text: "Walk from here" }));
        body.appendChild(h("p", { class: "hint", text: "Starts in " + nameOf(x.table) + ", the route table of its subnet." }));
        body.appendChild(traceBlock(x.table));
      }
    } else if (grp) {
      body.appendChild(kv([["Account", (grp.meta || {}).account], ["Region", (grp.meta || {}).region]]));
    }
    measure();
  }

  // Tell the graph how much room the detail panel takes, so framing leaves it clear.
  function measure() {
    var panel = $("detail");
    var beside = window.innerWidth > 700;
    graph.insets = { right: !panel.hidden && beside ? panel.offsetWidth + 24 : 0, bottom: !panel.hidden && !beside ? panel.offsetHeight + 16 : 0 };
  }

  // ---- actions -----------------------------------------------------------------------------------
  // Select a node: highlight it in the graph, open its details, keep the walk only while it is still relevant.
  function select(id, opts) {
    opts = opts || {};
    if (!opts.keepTrace && state.trace && id !== state.traceFrom && graphNode(id) !== state.traceFrom) clearTrace(true);
    state.selected = id || "";
    document.querySelectorAll(".row.is-selected").forEach(function (r) { r.classList.remove("is-selected"); });
    if (id) document.querySelectorAll('.row[data-id="' + cssEscape(id) + '"]').forEach(function (r) { r.classList.add("is-selected"); });
    graph.select(graphNode(state.selected));
    renderDetail();
    if (id && opts.from === "list") {
      if (window.innerWidth < NARROW) setList(false);
      requestAnimationFrame(function () { graph.reveal(graphNode(id)); });
    }
    saveHash();
  }

  function cssEscape(s) {
    return window.CSS && CSS.escape ? CSS.escape(s) : s.replace(/["\\]/g, "\\$&");
  }

  // Run a route walk with routing.js and draw it. The walk uses the same code the parity test checks against
  // lookup.py.
  function runTrace(ip, from) {
    state.trace = R.trace(model, ip, from);
    state.traceIp = ip;
    state.traceFrom = from;
    graph.setPath(state.trace);
    renderDetail();
    graph.framePath();
    saveHash();
  }

  function clearTrace(quiet) {
    state.trace = null;
    state.traceIp = "";
    state.traceFrom = "";
    graph.setPath(null);
    if (quiet !== true) {
      renderDetail();
      saveHash();
    }
  }

  var searchTimer = 0;
  // Update the search; typing waits 120 ms, Enter and the URL hash act at once.
  function setQuery(value, now) {
    state.query = value;
    clearTimeout(searchTimer);
    var go = function () {
      state.q = R.classify(state.query);
      renderSide();
      if (state.selected && model.tables[state.selected]) renderDetail();
      if (state.q.kind !== "empty" && app.classList.contains("list-closed")) setList(true);
      saveHash();
    };
    if (now) go();
    else searchTimer = setTimeout(go, 120);
  }

  function setList(open) {
    app.classList.toggle("list-closed", !open);
    $("toggle-list").setAttribute("aria-pressed", open ? "true" : "false");
  }

  // ---- URL state: #q=10.1.2.3&sel=<id>&trace=<ip>&from=<id> -----------------------------------------
  var hashTimer = 0;
  function saveHash() {
    clearTimeout(hashTimer);
    hashTimer = setTimeout(function () {
      var p = new URLSearchParams();
      if (state.query.trim()) p.set("q", state.query.trim());
      if (state.selected) p.set("sel", state.selected);
      if (state.trace) {
        p.set("trace", state.traceIp);
        p.set("from", state.traceFrom);
      }
      var s = p.toString();
      try {
        history.replaceState(null, "", s ? "#" + s : location.pathname + location.search);
      } catch (e) {
        /* file:// in some browsers */
      }
    }, 150);
  }

  // Restore the page from the URL hash at start (search, selection, walk).
  function loadHash() {
    var p = new URLSearchParams(location.hash.replace(/^#/, ""));
    var q = p.get("q") || "";
    if (q) {
      $("query").value = q;
      setQuery(q, true);
    }
    var sel = p.get("sel");
    var tr = p.get("trace"), from = p.get("from");
    var tracing = !!(tr && from && model.tables[from] && R.parseIP(tr));
    // With a trace, the trace is framed; zooming to the selection would undo that.
    if (known(sel)) select(sel, { from: tracing ? "hash" : "list" });
    if (tracing) {
      if (graphNode(state.selected) !== from) state.selected = from;
      runTrace(tr, from);
    }
  }

  // ---- legend ----------------------------------------------------------------------------------------
  // The key under the graph; shows only the platforms present.
  function renderLegend() {
    var lg = $("legend");
    var swatch = function (color, soft, label) {
      var i = h("i");
      i.style.background = palette[soft];
      i.style.boxShadow = "inset 0 0 0 2px " + palette[color];
      return h("span", null, [i, label]);
    };
    var line = function (cls, label) { return h("span", null, [h("i", { class: "line " + cls }), label]); };
    lg.textContent = "";
    var present = {};
    Object.keys(model.devices).forEach(function (id) { present[model.devices[id].platform] = 1; });
    if (present.aws) lg.appendChild(swatch("aws", "awsSoft", "AWS"));
    if (present.panos) lg.appendChild(swatch("panos", "panosSoft", "PAN-OS"));
    if (present.iosxe) lg.appendChild(swatch("iosxe", "iosxeSoft", "IOS-XE"));
    lg.appendChild(swatch("boxLine", "surface", "gateway / next hop"));
    lg.appendChild(line("", "routes to"));
    lg.appendChild(line("dotted", "continues into"));
    lg.appendChild(line("dashed", "shared subnet"));
    lg.appendChild(line("path", "route walk"));
  }

  // ---- wiring ----------------------------------------------------------------------------------------
  $("query").addEventListener("input", function (e) { setQuery(e.target.value); });
  $("query").addEventListener("keydown", function (e) {
    if (e.key === "Enter") {
      setQuery(e.target.value, true);
      var from = model.hosts[state.selected] ? model.hosts[state.selected].table : state.selected;
      if (state.q.kind === "ip" && from && model.tables[from]) {
        runTrace(state.q.text, from);
      } else {
        var first = document.querySelector("#side-body .row[data-id]");
        if (first) select(first.getAttribute("data-id"), { from: "list" });
      }
    } else if (e.key === "Escape") {
      e.target.value = "";
      setQuery("", true);
    } else if (e.key === "ArrowDown") {
      var row = document.querySelector("#side-body .row");
      if (row) {
        e.preventDefault();
        row.focus();
      }
    }
  });
  $("side-body").addEventListener("keydown", function (e) {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    var rows = Array.prototype.slice.call(document.querySelectorAll("#side-body .row")).filter(function (r) { return r.offsetParent; });
    var i = rows.indexOf(document.activeElement);
    if (i < 0) return;
    e.preventDefault();
    if (e.key === "ArrowDown" && rows[i + 1]) rows[i + 1].focus();
    else if (e.key === "ArrowUp") (rows[i - 1] || $("query")).focus();
  });
  $("toggle-list").addEventListener("click", function () { setList(app.classList.contains("list-closed")); });
  $("theme").addEventListener("click", function () {
    state.mode = T.nextMode(state.mode);
    T.saveMode(state.mode);
    palette = T.apply(T.resolve(state.mode));
    graph.setPalette(palette);
    renderLegend();
    $("theme").title = "Theme: " + state.mode;
  });
  $("theme").title = "Theme: " + state.mode;
  T.onSystemChange(function () {
    if (state.mode !== "auto") return;
    palette = T.apply(T.resolve("auto"));
    graph.setPalette(palette);
    renderLegend();
  });
  window.addEventListener("keydown", function (e) {
    var typing = /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName) || e.target.isContentEditable;
    if (e.key === "/" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      $("query").focus();
      $("query").select();
    } else if (e.key === "Escape" && !typing) {
      if (state.trace) clearTrace();
      else if (state.selected) select("");
    }
  });
  window.addEventListener("resize", measure);
  if (window.innerWidth < NARROW) setList(false);

  renderSide();
  renderFoot();
  renderLegend();
  // Lay out after the first paint so the page shows up at once on a big snapshot.
  requestAnimationFrame(function () {
    setTimeout(function () {
      try {
        graph.render(model);
      } catch (e) {
        $("graph-status").textContent = "The graph could not be drawn: " + e.message + ". The list, search and route walks still work.";
      }
      loadHash();
      if (state.q.kind !== "empty") renderSide();
      document.documentElement.setAttribute("data-ready", "1");
    }, 0);
  });
})();
