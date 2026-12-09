// Addresses, longest-prefix match, traces and search over the snapshot.
// Mirrors norn/routes/lookup.py; tests run both over the same data and compare.
// No DOM here: the file also runs under Node for those tests.
(function (root) {
  "use strict";

  // ---- addresses: {v: 4|6, n: BigInt} --------------------------------------------------------
  var V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

  // Dotted quad -> BigInt, or null. A leading zero (010.0.0.1) is refused, as Python's ipaddress does.
  function parseV4(text) {
    var m = V4.exec(text);
    if (!m) return null;
    var n = 0n;
    for (var i = 1; i <= 4; i++) {
      var o = Number(m[i]);
      if (o > 255 || (m[i].length > 1 && m[i][0] === "0")) return null;
      n = (n << 8n) | BigInt(o);
    }
    return n;
  }

  // IPv6 text -> BigInt, or null: zone cut off, one "::" expanded, an IPv4 tail read as two groups. BigInt because
  // 128 bits do not fit a Number.
  function parseV6(text) {
    text = text.split("%")[0].toLowerCase();
    if (!/^[0-9a-f:.]+$/.test(text) || text.indexOf(":") < 0) return null;
    var extra = []; // an embedded IPv4 tail (::ffff:10.0.0.1) is two more groups
    var m = /^(.*):(\d+\.\d+\.\d+\.\d+)$/.exec(text);
    if (m) {
      var v4 = parseV4(m[2]);
      if (v4 === null) return null;
      extra = [Number(v4 >> 16n).toString(16), Number(v4 & 0xffffn).toString(16)];
      text = m[1].endsWith(":") ? m[1] + ":" : m[1];
    }
    var halves = text.split("::");
    if (halves.length > 2) return null;
    var head = halves[0] ? halves[0].split(":") : [];
    var tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
    if (halves.length === 1) head = head.concat(extra);
    else tail = tail.concat(extra);
    var count = head.length + tail.length;
    if ((halves.length === 1 && count !== 8) || (halves.length === 2 && count > 7)) return null;
    var groups = head.concat(new Array(8 - count).fill("0"), tail);
    var n = 0n;
    for (var i = 0; i < 8; i++) {
      if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return null;
      n = (n << 16n) | BigInt(parseInt(groups[i], 16));
    }
    return n;
  }

  // Text -> {v: 4|6, n: BigInt}, or null. All address maths in this file works on that shape.
  function parseIP(text) {
    if (typeof text !== "string") return null;
    text = text.trim();
    var n = parseV4(text);
    if (n !== null) return { v: 4, n: n };
    n = parseV6(text);
    return n === null ? null : { v: 6, n: n };
  }

  function bits(v) {
    return v === 4 ? 32 : 128;
  }

  // "addr/len" -> {v, len, n: network address, hi: the top len bits}. Host bits are cleared, like
  // ip_network(strict=False).
  function parsePrefix(text) {
    if (typeof text !== "string") return null;
    var parts = text.trim().split("/");
    if (parts.length !== 2 || !/^\d{1,3}$/.test(parts[1])) return null;
    var ip = parseIP(parts[0]);
    if (!ip) return null;
    var len = Number(parts[1]);
    if (len > bits(ip.v)) return null;
    var shift = BigInt(bits(ip.v) - len);
    return { v: ip.v, len: len, n: (ip.n >> shift) << shift, hi: ip.n >> shift };
  }

  // Canonical text; must equal Python's str(ip_address) (tests/test_routes_js_parity.py checks it). Route walk and
  // lookup keys use it.
  function formatIP(ip) {
    if (ip.v === 4) {
      return [24n, 16n, 8n, 0n].map(function (s) { return String(Number((ip.n >> s) & 255n)); }).join(".");
    }
    var g = [];
    for (var i = 7; i >= 0; i--) g.push(Number((ip.n >> BigInt(i * 16)) & 0xffffn));
    // RFC 5952: the longest run (2+) of zero groups becomes "::", the first one on a tie.
    var best = -1, bestLen = 0, cur = -1, curLen = 0;
    for (var j = 0; j < 8; j++) {
      if (g[j] === 0) {
        if (cur < 0) (cur = j), (curLen = 0);
        curLen++;
        if (curLen > bestLen) (best = cur), (bestLen = curLen);
      } else cur = -1;
    }
    var hex = g.map(function (x) { return x.toString(16); });
    if (bestLen < 2) return hex.join(":");
    return hex.slice(0, best).join(":") + "::" + hex.slice(best + bestLen).join(":");
  }

  // True if the address is inside the prefix (same family, same top bits).
  function contains(prefix, ip) {
    return prefix.v === ip.v && ip.n >> BigInt(bits(ip.v) - prefix.len) === prefix.hi;
  }

  // ---- the model --------------------------------------------------------------------------
  // Index a snapshot once: tables, devices, gateways, hosts by id, and by address, plus owners (interface addresses)
  // and incoming next hops. Parses every prefix into route._p.
  function prepare(snap) {
    var m = {
      snap: snap,
      tables: {}, devices: {}, gateways: {}, groups: {}, hosts: {},
      hostsAt: {}, // canonical ip -> [host]
      hostsIn: {}, // vpc or table id -> [host]
      owners: {}, // canonical ip -> [{table, interface, device}]
      incoming: {}, // node id -> [{table, route}]
      tableList: snap.tables || [],
    };
    (snap.groups || []).forEach(function (g) { m.groups[g.id] = g; });
    (snap.devices || []).forEach(function (d) { m.devices[d.id] = d; d.tables = []; });
    (snap.gateways || []).forEach(function (g) {
      g.next = g.next || [];
      m.gateways[g.id] = g;
    });
    m.tableList.forEach(function (t) {
      t.routes = t.routes || [];
      t.meta = t.meta || {};
      m.tables[t.id] = t;
      if (m.devices[t.device]) m.devices[t.device].tables.push(t.id);
      t.routes.forEach(function (r) {
        r.next_hops = r.next_hops || [];
        r.active = r.active !== false;
        r._p = parsePrefix(r.prefix);
        r.next_hops.forEach(function (h) {
          if (h.to) (m.incoming[h.to] = m.incoming[h.to] || []).push({ table: t.id, route: r });
        });
      });
    });
    (snap.hosts || []).forEach(function (x) {
      m.hosts[x.id] = x;
      x.ips = x.ips || [];
      x.security_groups = x.security_groups || [];
      x.ips.forEach(function (a) {
        var ip = parseIP(a);
        if (ip) (m.hostsAt[formatIP(ip)] = m.hostsAt[formatIP(ip)] || []).push(x);
      });
      [x.device, x.table].forEach(function (k) { if (k) (m.hostsIn[k] = m.hostsIn[k] || []).push(x); });
    });
    (snap.interfaces || []).forEach(function (i) {
      (i.addresses || []).forEach(function (a) {
        var ip = parseIP(a.split("/")[0]);
        if (!ip) return;
        var key = formatIP(ip);
        (m.owners[key] = m.owners[key] || []).push({ table: i.table, interface: i.name, device: i.device });
      });
    });
    return m;
  }

  var RANK = { local: 0, connected: 0, static: 1, propagated: 2 };
  // Tie-break among routes of one prefix length: local/connected, then static, then propagated, then the distance.
  // Same as _rank in lookup.py.
  function rank(r) {
    var p = r.protocol in RANK ? RANK[r.protocol] : 1;
    return [p, r.distance == null ? 0 : r.distance];
  }
  function cmpRank(a, b) {
    var x = rank(a), y = rank(b);
    return x[0] - y[0] || x[1] - y[1];
  }

  // Longest-prefix match in one table. Same rules as best_routes in lookup.py: inactive routes never match, the
  // longest prefix wins, and equal-length routes that rank the same are all returned (equal-cost).
  function bestRoutes(table, ip) {
    var bestLen = -1, hits = [];
    for (var i = 0; i < table.routes.length; i++) {
      var r = table.routes[i];
      if (!r.active || !r._p || !contains(r._p, ip)) continue;
      if (r._p.len > bestLen) (bestLen = r._p.len), (hits = [r]);
      else if (r._p.len === bestLen) hits.push(r);
    }
    if (hits.length > 1) {
      var top = hits.slice().sort(cmpRank)[0];
      hits = hits.filter(function (r) { return cmpRank(r, top) === 0; });
    }
    return hits;
  }

  // Every table's best routes for an address, most specific first, ties by table id (the Python order).
  function lookupAll(m, ip) {
    var out = [];
    m.tableList.forEach(function (t) {
      var routes = bestRoutes(t, ip);
      if (routes.length) out.push({ table: t.id, routes: routes, prefixlen: routes[0]._p.len });
    });
    out.sort(function (a, b) { return b.prefixlen - a.prefixlen || (a.table < b.table ? -1 : a.table > b.table ? 1 : 0); });
    return out;
  }

  // Next hop as text. Must build the same string as describe_hop in lookup.py: it is part of what the parity test
  // compares.
  function describeHop(h) {
    var parts = [];
    if (h.ip) parts.push("via " + h.ip);
    if (h.vrf) parts.push("vrf " + h.vrf);
    if (h.target && h.target !== "local") parts.push(h.target);
    if (h.interface) parts.push(h.interface);
    if (h.discard) parts.push("discard");
    return parts.join(" ") || "-";
  }

  var MAX_HOPS = 32, MAX_PATHS = 8;

  // Wording for a walk that leaves the collected data through a gateway. A "%" is replaced by the gateway name, else
  // the name is appended. Mirrors _exit_text in lookup.py.
  var EXIT_TEXT = {
    igw: "leaves AWS through internet gateway ",
    eigw: "leaves AWS through egress-only internet gateway ",
    neighbor: "leaves the collected network via next hop ",
    vpn: "enters VPN %; the device at the far end was not collected",
    vgw: "enters virtual private gateway %; the far end was not collected",
    nat: "NAT gateway %; its subnet's route table was not collected",
    vpce: "sent to VPC endpoint ",
    "gwlb-endpoint": "sent to gateway load balancer endpoint %; its subnet's route table was not collected",
    eni: "sent to network interface ",
    dxgw: "leaves through Direct Connect gateway ",
    pcx: "crosses peering % into a VPC that was not collected",
    "tgw-attachment": "enters transit gateway via ",
  };
  // Text for a gateway exit; falls back to "reaches <kind> <name>" for kinds not listed.
  function exitText(g) {
    var t = EXIT_TEXT[g.kind];
    if (!t) return "reaches " + g.kind + " " + g.name;
    return t.indexOf("%") >= 0 ? t.replace("%", g.name) : t + g.name;
  }

  // Readable names for host kinds. Mirrors HOST_KINDS in lookup.py.
  var HOST_KINDS = {
    instance: "EC2 instance", nlb: "network load balancer", alb: "application load balancer",
    gwlb: "gateway load balancer", elb: "classic load balancer", "gwlb-endpoint": "gateway load balancer endpoint",
    vpce: "interface endpoint", nat: "NAT gateway", lambda: "Lambda function", rds: "RDS database",
    "tgw-attachment": "transit gateway attachment", resolver: "Route 53 Resolver endpoint", eni: "network interface",
  };
  function hostText(x) {
    var label = HOST_KINDS[x.kind] || x.kind;
    return x.name === label ? x.name : x.name + ", " + label;
  }

  // Device tables are mostly called "default"; nameOf prefixes them with their device ("fw-dc1 / default").
  var DEVICE_TABLES = { vrf: 1, "virtual-router": 1, "logical-router": 1 };
  // Device tables are mostly called "default": name them with their device ("fw-dc1 / default").
  // A readable label for any node id.
  function nameOf(m, id) {
    var t = m.tables[id];
    if (t && DEVICE_TABLES[t.kind] && m.devices[t.device]) return m.devices[t.device].name + " / " + t.name;
    var x = t || m.gateways[id] || m.devices[id] || m.groups[id] || m.hosts[id];
    return x ? x.name : id;
  }

  // -> [{steps: [{node, kind, route, protocol, via, note}], result, detail}]
  // The route walk, a line-for-line twin of trace() in lookup.py: depth-first, branching on equal-cost routes and
  // gateways, ending each branch in local, leaves, blackhole, no-route, loop, unresolved or limit. It reads tables
  // only and says nothing about ACLs, policy, NAT or security groups. Change both together; the parity test compares
  // result, node list and detail text.
  function trace(m, ipText, start) {
    var ip = typeof ipText === "string" ? parseIP(ipText) : ipText;
    if (!ip) throw new Error("not an IP address");
    if (!m.tables[start]) throw new Error("no table " + start);
    var key = formatIP(ip);
    var paths = [];

    function ownerText() {
      var found = m.owners[key];
      if (!found || !found.length) return "";
      var d = m.devices[found[0].device];
      return (d ? d.name : found[0].device) + " " + found[0].interface;
    }

    // One table of the walk. `visited` is copied per branch, so two equal-cost branches may both pass a table without
    // that being a loop.
    function walk(tid, steps, visited) {
      if (paths.length >= MAX_PATHS) return;
      var t = m.tables[tid];
      if (visited[tid]) {
        paths.push({ steps: steps.concat([{ node: tid, kind: "table", note: "loop" }]), result: "loop",
                     detail: "back at " + t.name + ": a routing loop" });
        return;
      }
      if (steps.length >= MAX_HOPS) {
        paths.push({ steps: steps, result: "limit", detail: "stopped after " + MAX_HOPS + " hops" });
        return;
      }
      visited = Object.assign({}, visited);
      visited[tid] = true;
      var routes = bestRoutes(t, ip);
      if (!routes.length) {
        paths.push({ steps: steps.concat([{ node: tid, kind: "table", note: "no route" }]), result: "no-route",
                     detail: t.name + " has no route to " + key });
        return;
      }
      for (var i = 0; i < routes.length; i++) {
        var r = routes[i];
        var hops = r.next_hops.length ? r.next_hops : [{}];
        for (var j = 0; j < hops.length; j++) {
          var h = hops[j];
          var here = steps.concat([{ node: tid, kind: "table", route: r.prefix, protocol: r.protocol, via: describeHop(h) }]);
          if (h.discard) {
            paths.push({ steps: here, result: "blackhole",
                         detail: r.prefix + " is a " + (r.state === "blackhole" ? "blackhole" : "discard") + " route in " + t.name });
          } else if (r.protocol === "connected" || r.protocol === "local" || h.target === "local") {
            var who = ownerText();
            who = who ? "on " + who : "";
            var host = (m.hostsAt[key] || []).filter(function (x) { return x.device === t.device; })[0];
            if (!who && host) who = hostText(host);
            var dev = m.devices[t.device];
            var where = h.interface ? "on " + h.interface : "in " + (dev ? dev.name : t.device);
            paths.push({ steps: here, result: "local", host: host ? host.id : "",
                         detail: key + " is " + (who || "directly connected") + " (" + r.prefix + " " + where + ")" });
          } else if (!h.to) {
            paths.push({ steps: here, result: "unresolved", detail: "next hop " + describeHop(h) + " is not in the collected data" });
          } else if (m.tables[h.to]) {
            walk(h.to, here, visited);
          } else if (m.gateways[h.to]) {
            var g = m.gateways[h.to];
            var gstep = { node: g.id, kind: "gateway", note: g.kind };
            var nxt = g.next.filter(function (n) {
              return m.tables[n] && (!g.pass_through || m.tables[n].device !== t.device);
            });
            if (!nxt.length) {
              paths.push({ steps: here.concat([gstep]), result: g.kind === "tgw-attachment" ? "unresolved" : "leaves",
                           detail: exitText(g) });
            }
            for (var k = 0; k < nxt.length; k++) walk(nxt[k], here.concat([gstep]), visited);
          } else {
            paths.push({ steps: here, result: "unresolved", detail: h.to + " has no routing table in the collected data" });
          }
          if (paths.length >= MAX_PATHS) return;
        }
      }
    }

    walk(start, [], {});
    return paths;
  }

  // ---- search -----------------------------------------------------------------------------
  // "10.1.2.3" -> ip, "10.1.0.0/16" -> prefix, anything else -> text.
  // What the search box holds: an IP (lookup), a prefix (prefix search) or free text.
  function classify(query) {
    var q = (query || "").trim();
    if (!q) return { kind: "empty" };
    var ip = parseIP(q);
    if (ip) return { kind: "ip", ip: ip, text: formatIP(ip) };
    var p = parsePrefix(q);
    if (p) return { kind: "prefix", prefix: p, text: formatIP({ v: p.v, n: p.n }) + "/" + p.len };
    return { kind: "text", terms: q.toLowerCase().split(/\s+/).filter(Boolean) };
  }

  // Routes equal to, inside, or covering a prefix.
  // Routes equal to, inside or covering a prefix. Same as prefix_search in lookup.py.
  function prefixSearch(m, p, limit) {
    var out = { exact: [], within: [], covering: [], total: 0 };
    limit = limit || 400;
    m.tableList.forEach(function (t) {
      t.routes.forEach(function (r) {
        var q = r._p;
        if (!q || q.v !== p.v) return;
        var rel = "";
        if (q.len === p.len && q.n === p.n) rel = "exact";
        else if (q.len > p.len && contains(p, { v: q.v, n: q.n })) rel = "within";
        else if (q.len < p.len && contains(q, { v: p.v, n: p.n })) rel = "covering";
        if (!rel) return;
        out.total++;
        if (out[rel].length < limit) out[rel].push({ table: t.id, route: r });
      });
    });
    out.covering.sort(function (a, b) { return b.route._p.len - a.route._p.len; });
    out.within.sort(function (a, b) { return a.route._p.len - b.route._p.len; });
    return out;
  }

  // Free-text search over names, ids, kinds, addresses and route text. Every term must match.
  function textSearch(m, terms, limit) {
    limit = limit || 300;
    function hit(s) {
      s = s.toLowerCase();
      return terms.every(function (t) { return s.indexOf(t) >= 0; });
    }
    var nodes = [], routes = [], routeTotal = 0;
    Object.keys(m.devices).forEach(function (id) {
      var d = m.devices[id];
      if (hit([d.name, d.id, d.platform, d.kind, JSON.stringify(d.meta || {})].join(" "))) nodes.push(id);
    });
    m.tableList.forEach(function (t) {
      var dev = m.devices[t.device];
      if (hit([t.name, t.id, t.kind, dev ? dev.name : "", JSON.stringify(t.meta || {})].join(" "))) nodes.push(t.id);
    });
    Object.keys(m.gateways).forEach(function (id) {
      var g = m.gateways[id];
      if (hit([g.name, g.id, g.kind, (g.match_ips || []).join(" "), JSON.stringify(g.meta || {})].join(" "))) nodes.push(id);
    });
    Object.keys(m.hosts).forEach(function (id) {
      var x = m.hosts[id];
      if (hit([x.name, x.id, x.kind, HOST_KINDS[x.kind] || "", x.ips.join(" "), (x.subnets || []).join(" "), (x.security_groups || []).join(" "),
               JSON.stringify(x.meta || {})].join(" "))) nodes.push(id);
    });
    m.tableList.forEach(function (t) {
      t.routes.forEach(function (r) {
        var s = r.prefix + " " + r.protocol + " " + (r.code || "") + " " + r.next_hops.map(describeHop).join(" ");
        if (hit(s)) {
          routeTotal++;
          if (routes.length < limit) routes.push({ table: t.id, route: r });
        }
      });
    });
    return { nodes: nodes.slice(0, limit), nodeTotal: nodes.length, routes: routes, routeTotal: routeTotal };
  }

  // What other scripts (and the Node parity test) can call.
  var api = {
    parseIP: parseIP, parsePrefix: parsePrefix, formatIP: formatIP, contains: contains,
    prepare: prepare, bestRoutes: bestRoutes, lookupAll: lookupAll, trace: trace, describeHop: describeHop,
    classify: classify, prefixSearch: prefixSearch, textSearch: textSearch, nameOf: nameOf,
    hostText: hostText, HOST_KINDS: HOST_KINDS,
  };
  root.RVRouting = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
