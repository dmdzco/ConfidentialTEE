// graph_page_harness.js: a small fake browser for the classic graph page, plain JavaScript that runs the same
// in Node and in JavaScriptCore (JSContext). Evaluate it in a fresh global scope, call __H.install(opts), evaluate the page
// script, then __H.pump(). Nothing here touches the network, a file or a real graph: the data is made by makeGraphData.
(function (G) {
  'use strict';
  const H = G.__H = { rec: [], timers: [], rafs: [], inserted: [], measureCalls: 0, clears: 0, styleReads: 0, frames: 0, clock: 0, els: {}, opts: {} };

  function mulberry32(a) {
    return function () {
      a |= 0; a = a + 0x6D2B79F5 | 0;
      let t = Math.imul(a ^ a >>> 15, 1 | a);
      t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
      return ((t ^ t >>> 14) >>> 0) / 4294967296;
    };
  }

  // A seeded invented graph shaped like the app's: an owner, contacts with the people and things that came up in their
  // conversations (local nodes, attached_to the contact), and shared nodes (places, groups) joined to several people.
  H.makeGraphData = function (N, seed, shape) {
    const rnd = mulberry32(seed), pick = a => a[Math.floor(rnd() * a.length)];
    const types = ['PERSON', 'PLACE', 'ORG', 'SCHOOL', 'GROUP', 'EVENT', 'ACTIVITY', 'ITEM'];
    const nC = Math.max(2, Math.round(N * 0.06)), ents = [], edges = [], locals = [];
    const mk = (id, name, type, identity, kind, extra) => Object.assign({ id, name, type, identity, kind, attached_to: [], pagerank: rnd() * 0.01, served: rnd() < 0.9 }, extra || {});
    ents.push(mk('e0', 'Pat Owner', 'PERSON', 'owner', 'key', { pagerank: 0.4, summaries: [{ period: '2026', kind: 'year', text: 'A year.' }, { period: '2026-10', kind: 'month', text: 'October.' }, { period: '2026-11', kind: 'month', text: 'November.' }] }));
    for (let i = 1; i <= nC && i < N; i++) ents.push(mk('e' + i, 'Contact ' + i, 'PERSON', 'contact', 'key', { pagerank: 0.05 + rnd() * 0.2, description: 'Friend number ' + i, summaries: rnd() < 0.5 ? [{ period: '2026-10', kind: 'month', text: 'Talked.' }] : [] }));
    for (let i = nC + 1; i < N; i++) {
      if (rnd() < 0.7) { const c = 1 + Math.floor(rnd() * nC); ents.push(mk('e' + i, 'Local ' + i, pick(types), 'local', 'local', { attached_to: ['e' + c] })); locals.push([i, c]); }
      else ents.push(mk('e' + i, 'Shared ' + i, pick(types), 'global', 'shared'));
    }
    const edge = (s, o, p) => edges.push({ s: 'e' + s, o: 'e' + o, subject: ents[s].name, object: ents[o].name, predicate: p, status: rnd() < 0.1 ? 'planned' : 'active', from: '2021-0' + (1 + Math.floor(rnd() * 9)) + '-01', to: '', flags: rnd() < 0.1 ? ['planned@x'] : [], lanes: rnd() < 0.5 ? ['summary'] : ['keywords', 'summary'], messages: Math.floor(rnd() * 50) });
    // 'chain': the contacts hang off each other in a line, so the layout spreads over many grid cells; the default fans them all out from the owner (compact).
    for (let c = 1; c <= nC && c < N; c++) { if (shape === 'chain') { if (c === 1 || c % 40 === 0) edge(0, c, 'friend_of'); if (c > 1) edge(c - 1, c, 'friend_of'); } else edge(0, c, 'friend_of'); }
    const byC = {};
    for (const [i, c] of locals) { edge(c, i, pick(['friend_of', 'attended', 'does_activity'])); (byC[c] = byC[c] || []).push(i); if (rnd() < 0.9 && byC[c].length > 1) edge(pick(byC[c]), i, 'works_with'); }
    for (let i = nC + 1; i < N; i++) if (ents[i].kind === 'shared') for (let k = 0; k < 3; k++) {
      const near = shape === 'chain' ? Math.max(1, Math.min(nC, 1 + Math.floor(((i - nC) / (N - nC)) * nC) + Math.floor(rnd() * 5) - 2)) : Math.floor(rnd() * N);
      edge(i, near, pick(['lives_in', 'member_of', 'located_in']));
    }
    return { entities: ents, edges: edges.filter(e => e.s !== e.o) };
  };

  function el(tag, id) {
    const e = { tag, id, style: { setProperty() {} }, hidden: false, textContent: '', innerHTML: '', children: [], className: '', open: false, offsetHeight: 54, listeners: {}, dataset: {},
      classList: { toggle() {}, add() {}, remove() {}, contains() { return false; } },
      addEventListener(t, f) { (e.listeners[t] = e.listeners[t] || []).push(f); },
      appendChild(c) { e.children.push(c); return c; },
      querySelectorAll() { return []; },
      insertAdjacentHTML(pos, html) { H.inserted.push({ id, pos, html }); },
      scrollIntoView() {},
      getBoundingClientRect() { return { width: 900, height: 600, left: 0, top: 0 }; } };
    return e;
  }

  // Everything a real canvas would be asked to draw goes into H.rec (reset by each clearRect, so it is the last frame).
  function makeCtx() {
    const store = {};
    return new Proxy(store, {
      get(t, k) {
        if (k in t) return t[k];
        if (k === 'measureText') return s => { H.measureCalls++; return { width: String(s).length * 6.5 + (String(t.font).indexOf('600') >= 0 ? 3 : 0) }; };
        if (k === 'clearRect') return (...a) => { H.clears++; H.rec = [['clearRect'].concat(a)]; };
        return (...a) => { H.rec.push([k].concat(a)); };
      },
      set(t, k, v) { t[k] = v; H.rec.push(['=', k, v]); return true; }
    });
  }

  H.install = function (opts) {
    opts = opts || {};
    H.opts = opts;
    const light = !!opts.light;
    const vars = light ? { '--hot': '#1c1c1a', '--edge': '#b9b8b0', '--muted': '#6b6a64', '--surface': '#fcfcfb', '--text': '#1c1c1a' }
                       : { '--hot': '#fcfbf8', '--edge': '#5a605c', '--muted': '#9a9288', '--surface': '#171a18', '--text': '#f0ece4' };
    const ids = ['c', 'tip', 'side', 'servedbox', 'back', 'count', 'legend', 'served', 'labels', 'q', 'tbl', 'head', 'rest', 'title', 'about'];
    for (const id of ids) H.els[id] = el('div', id);
    H.els.c.getContext = () => H.ctx;
    H.ctx = makeCtx();
    const details = el('details', 'details'); details.children.push(H.els.tbl); H.els.tbl.parentNode = details; H.details = details;
    if (opts.kgText !== undefined) { H.els.kg = el('script', 'kg'); H.els.kg.textContent = opts.kgText; }
    const def = (k, v) => Object.defineProperty(G, k, { value: v, configurable: true, writable: true, enumerable: false });
    def('document', {
      getElementById: id => H.els[id] || null,
      createElement: tag => el(tag, null),
      documentElement: el('html', 'html')
    });
    def('window', G); def('parent', G); def('location', { hash: opts.hash || '' });
    def('devicePixelRatio', 2);
    def('matchMedia', q => ({ matches: String(q).indexOf('light') >= 0 ? light : !light, onchange: null }));
    def('getComputedStyle', () => ({ getPropertyValue: n => { H.styleReads++; return ' ' + vars[n] + ' '; } }));
    def('addEventListener', (t, f) => { (H.windowListeners = H.windowListeners || {})[t] = f; });
    def('setTimeout', opts.noTimers ? undefined : (f => { H.timers.push(f); return H.timers.length; }));
    if (!opts.noRaf) def('requestAnimationFrame', f => { H.rafs.push(f); return H.rafs.length; });
    def('performance', { now: opts.realClock ? (() => Date.now()) : (() => (H.clock += 1)) });
  };

  // Runs timers and animation frames until none are left (a timer first, then a frame, like a busy page).
  H.pump = function (limit) {
    let n = 0;
    while ((H.timers.length || H.rafs.length) && n++ < (limit || 1e6)) {
      if (H.timers.length) H.timers.shift()();
      if (H.rafs.length) { const fs = H.rafs.splice(0); H.frames++; fs.forEach(f => f()); }
    }
    return n;
  };

  // Float64 bits as text, so -0 and 1-ulp differences cannot hide.
  H.bits = function (xs) {
    const f = new Float64Array(1), u = new Uint32Array(f.buffer), out = [];
    for (const x of xs) { f[0] = x; out.push(u[1].toString(16) + ':' + u[0].toString(16)); }
    return out;
  };

  // The all-pairs repulsion loop of the page this layout replaced, verbatim, on the node objects (a.vx/a.vy are added to).
  function oldRepel(nodes, alpha) {
    for (let i = 0; i < nodes.length; i++) { const a = nodes[i]; for (let j = i + 1; j < nodes.length; j++) { const b = nodes[j]; let dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy + 0.01;
      if (d2 > 640000) continue; const own = a.home === b || b.home === a || (a.home && a.home === b.home), f = 6500 * alpha / d2 * (own ? 0.3 : Math.max(a.w, b.w)), d = Math.sqrt(d2); dx /= d; dy /= d; a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f; } }
  }

  // On the loaded page: scatters the nodes over a square of side `spread`, then for `steps` rounds runs the old loop on the node objects and the page's
  // repulsion function (`fn`, a global function name) on its typed arrays, from the same positions and velocities, and lists every velocity that differs
  // in any bit. Between rounds the nodes move a little (the page's pair lists are reused) or a lot (they are built again).
  // `poison` ({ i, x }, optional) gives node i an x that is not a finite number (NaN, Infinity) before the first round.
  H.checkRepulsion = function (steps, seed, spread, fn, poison) {
    const rnd = mulberry32(seed), n = nodes.length, bad = [], run = G[fn];
    for (let i = 0; i < n; i++) { const x = (rnd() - 0.5) * spread, y = (rnd() - 0.5) * spread; nodes[i].x = LX[i] = x; nodes[i].y = LY[i] = y; nodes[i].vx = LVX[i] = (rnd() - 0.5) * 30; nodes[i].vy = LVY[i] = (rnd() - 0.5) * 30; }
    if (poison) nodes[poison.i].x = LX[poison.i] = poison.x;
    gValid = false;
    for (let s = 0; s < steps; s++) {
      const alpha = 0.05 + rnd() * 0.95;
      oldRepel(nodes, alpha); run(alpha);
      for (let i = 0; i < n; i++) if (!Object.is(nodes[i].vx, LVX[i]) || !Object.is(nodes[i].vy, LVY[i])) bad.push([s, i]);
      const far = s % 4 === 3;
      for (let i = 0; i < n; i++) {
        const mx = (rnd() - 0.5) * (far ? 900 : 60), my = (rnd() - 0.5) * (far ? 900 : 60);
        nodes[i].x = LX[i] = LX[i] + mx; nodes[i].y = LY[i] = LY[i] + my; nodes[i].vx = LVX[i] = LVX[i] * 0.82; nodes[i].vy = LVY[i] = LVY[i] * 0.82;
      }
    }
    return bad.slice(0, 5);
  };

  H.openEdgeTable = function (open) { H.details.open = open; (H.details.listeners.toggle || []).forEach(f => f()); };
})(typeof globalThis !== 'undefined' ? globalThis : this);
