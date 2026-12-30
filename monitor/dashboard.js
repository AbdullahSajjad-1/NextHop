// The dashboard page. The monitor streams what the routers report (see monitor/web.py), this file
// draws it. What a route is and what it costs is worked out in routes.js.
import {net, linkId, hopsOf, linkCost, linkState, pathCost, follow, tree, allRoutes, nameOf, entryRouter} from './routes.js';

const $ = id => document.getElementById(id);
const chosen = {from: null, to: null, view: 'route'};
const calm = matchMedia('(prefers-reduced-motion: reduce)');
const portrait = matchMedia('(max-width: 560px)');

// Text always goes in as text, never as HTML: names and addresses come from the network.
function build(element, attributes, children) {
  for (const [name, value] of Object.entries(attributes)) {
    if (name.startsWith('on')) element[name] = value;
    else if (value !== null && value !== false) element.setAttribute(name, value === true ? '' : value);
  }
  element.append(...children.flat().filter(child => child !== null && child !== undefined && child !== ''));
  return element;
}
const html = (tag, attributes = {}, ...children) => build(document.createElement(tag), attributes, children);
const svg = (tag, attributes = {}, ...children) =>
  build(document.createElementNS('http://www.w3.org/2000/svg', tag), attributes, children);

// The special space and hyphen keep "R1 →" and "R3-R6" together at the end of a line.
const arrows = path => path.join('\u00a0→ ');
const link = ([a, b]) => `${a}\u2011${b}`;
const list = names => names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} and ${names.at(-1)}`;
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
const ms = value => value < 10 ? `${value.toFixed(1)} ms` : value < 1000 ? `${value.toFixed(0)} ms` : `${(value / 1000).toFixed(1)} s`;
const costSum = path => {
  const costs = hopsOf(path).map(([a, b]) => linkCost(a, b)), total = costs.reduce((x, y) => x + y, 0);
  return costs.length > 1 ? `${costs.join(' + ')} = ${total}` : String(total);
};
// First report to last. Not the first and last in the list, for the reason given in onPacket.
const tripTime = reports => (Math.max(...reports.map(r => r.t)) - Math.min(...reports.map(r => r.t))) * 1000;
const areDown = links => links.length > 1 ? `links ${list(links.map(link))} are down` : `link ${link(links[0])} is down`;
const who = vip => net.topo.endpoints[nameOf(vip)] ? `the ${nameOf(vip)}` : nameOf(vip);
const machineOf = router => Object.keys(net.topo.machines).find(m => net.topo.machines[m].routers.includes(router));

// ------------------------------------------------------------------ why a route was chosen
function whyChosen(path) {
  const route = {path, cost: pathCost(path)}, all = allRoutes(path[0], path.at(-1));
  if (!all.length) return `Cost ${costSum(route.path)}.`;
  const same = other => other.path.join() === route.path.join();
  const working = all.filter(r => !r.broken.length), rest = working.filter(r => !same(r));
  const blocked = all.find(r => r.broken.length && r.cost < route.cost);
  if (working[0]?.cost < route.cost) return `Cost ${costSum(route.path)}. A cheaper way exists, the routers are still recalculating.`;
  let text = `Cost ${costSum(route.path)}, the lowest of ${plural(working.length, 'working way')}.`;
  if (!rest.length) text = `Cost ${costSum(route.path)}. It is the only working way left.`;
  else if (rest[0].cost === route.cost) text += ` ${arrows(rest[0].path)} costs the same; the routers settle a tie by a fixed rule, so the route does not flip back and forth.`;
  else text += ` The next best, ${arrows(rest[0].path)}, costs ${rest[0].cost}.`;
  if (blocked) text += ` ${arrows(blocked.path)} would cost only ${blocked.cost}, but ${areDown(blocked.broken)}.`;
  return text;
}

// ------------------------------------------------------------------------------------- map
// Places for the lab's topology. On a narrow screen x and y swap, so host B moves below host A.
const PLACES = {R1: [150, 390], R2: [150, 140], R3: [400, 140], R4: [400, 390], sender: [62, 478],
  R5: [890, 140], R6: [640, 140], R7: [640, 390], R8: [890, 390], receiver: [978, 478]};
const place = {};   // name -> [x, y] on the map as it is drawn now
const map = {};     // the parts of the map that change

function layout() {
  const {routers, endpoints, machines} = net.topo, flip = ([x, y]) => portrait.matches ? [y, x] : [x, y];
  const hosts = Object.values(machines);
  const known = hosts.length === 2 && hosts[0].routers.join() === 'R1,R2,R3,R4' && routers.length === 8;
  for (const name in place) delete place[name];
  routers.forEach((r, i) => {
    const angle = 2 * Math.PI * i / routers.length - Math.PI / 2;
    place[r] = flip(known ? PLACES[r] : [520 + 400 * Math.cos(angle), 270 + 190 * Math.sin(angle)]);
  });
  for (const [name, {router}] of Object.entries(endpoints)) {
    place[name] = known && PLACES[name] ? flip(PLACES[name]) : [place[router][0] + 60, place[router][1] + 50];
  }
  return known;
}

function buildMap() {
  const known = layout(), [w, h] = portrait.matches ? [540, 1040] : [1040, 540];
  const box = (x, y, width, height) => portrait.matches ? {x: y, y: x, width: height, height: width} : {x, y, width, height};
  const back = svg('g');
  if (known) {
    Object.entries(net.topo.machines).forEach(([name, machine], i) => {
      const area = box(i ? 585 : 30, 20, 425, 500);
      back.append(svg('rect', {class: `zone zone${i}`, rx: 26, ...area}),
        svg('text', {class: 'zoneName', x: area.x + 24, y: portrait.matches && i ? area.y + 372 : area.y + 36},
          name.replace('host-a', 'Host A').replace('host-b', 'Host B'),
          svg('tspan', {class: 'small', ...(portrait.matches ? {x: area.x + 24, dy: 24} : {dx: 10})}, machine.subnet)));
    });
    const [x, y] = portrait.matches ? [270, 520] : [520, 270];
    back.append(svg('rect', {class: 'bridge', rx: 14, ...box(467, 20, 106, 500)}),
      svg('text', {class: 'small middle', x, y: y - 4}, 'Linux'), svg('text', {class: 'small middle', x, y: y + 18}, 'router'));
  }
  for (const [name, {vip, router}] of Object.entries(net.topo.endpoints)) {
    const [x, y] = place[name], [rx, ry] = place[router], left = !portrait.matches && x < rx;
    back.append(svg('path', {class: 'stub', d: `M${rx} ${ry}L${x} ${y}`}),
      svg('g', {class: 'laptop', transform: `translate(${x} ${y})`},
        svg('rect', {x: -14, y: -13, width: 28, height: 19, rx: 3}), svg('path', {d: 'M-20 11h40'})),
      svg('text', {class: `small ${left ? '' : 'right'}`, x: x + (left ? 30 : -30), y: y + 6}, `${name} ${vip}`));
  }

  map.links = {};
  const links = svg('g');
  for (const [a, b, cost] of net.topo.links) {
    const [x1, y1] = place[a], [x2, y2] = place[b];
    // Diagonals cross in the middle, so their cost sits nearer to one end.
    const at = Math.abs(x1 - x2) > 5 && Math.abs(y1 - y2) > 5 ? .3 : .5;
    const x = x1 + (x2 - x1) * at, y = y1 + (y2 - y1) * at;
    const g = svg('g', {}, svg('path', {class: 'line', d: `M${x1} ${y1}L${x2} ${y2}`}));
    const badge = svg('g', {transform: `translate(${x} ${y})`}, svg('title', {}, `Link ${a}-${b}, cost ${cost}`),
      svg('circle', {class: 'cost', r: 17}), svg('text', {class: 'middle costText', y: 6.5}, String(cost)),
      svg('path', {class: 'cross', d: 'M-8-8 8 8M8-8-8 8'}));
    map.links[linkId(a, b)] = {g, badge, a, b, at};
    links.append(g);
  }

  map.nodes = {};
  const nodes = svg('g');
  for (const r of net.topo.routers) {
    const [x, y] = place[r];
    const label = portrait.matches ? {x: x < 270 ? -42 : 42, y: 6, class: x < 270 ? 'total right' : 'total'}
      : {x: 0, y: y < 265 ? -44 : 58, class: 'total middle'};
    const total = svg('text', label);
    const g = svg('g', {transform: `translate(${x} ${y})`, onclick: () => choose({from: r})},
      svg('title', {}, `${r}, ${net.topo.prefixes[r]}. Click to start from here.`),
      svg('circle', {class: 'station', r: 30}), svg('text', {class: 'middle name', y: 8}, r), total);
    map.nodes[r] = {g, total};
    nodes.append(g);
  }

  map.route = svg('path', {class: 'route', pathLength: 1});
  map.oldRoute = svg('path', {class: 'route old'});
  map.arrows = svg('g', {class: 'arrows'});
  map.badges = svg('g', {}, Object.values(map.links).map(l => l.badge));
  map.ripples = svg('g');
  map.packets = svg('g');
  map.drawn = '';
  tokens.clear();
  $('map').setAttribute('viewBox', `0 0 ${w} ${h}`);
  $('map').replaceChildren(back, links, map.oldRoute, map.route, map.arrows, map.badges, map.ripples, map.packets, nodes);
}

function drawMap(route) {
  const showTree = chosen.view === 'tree', used = showTree ? tree(chosen.from) : new Set();
  for (const [id, {g, badge, a, b}] of Object.entries(map.links)) {
    const state = linkState(a, b);
    const on = state === 'up' && (used.has(id) || (!showTree && route.status === 'ok' && hopsOf(route.path).some(([x, y]) => linkId(x, y) === id)));
    g.setAttribute('class', `link ${state} ${used.has(id) && state === 'up' ? 'used' : ''}`);
    badge.setAttribute('class', `badge ${state} ${on ? 'on' : ''}`);
  }
  let sum = 0;
  const onRoute = {[chosen.from]: 0};
  if (route.status === 'ok') hopsOf(route.path).forEach(([a, b]) => { onRoute[b] = sum += linkCost(a, b); });
  for (const [r, {g, total}] of Object.entries(map.nodes)) {
    const there = showTree ? follow(chosen.from, r) : {status: r in onRoute ? 'ok' : 'none', cost: onRoute[r]};
    const kind = r === chosen.from ? 'start' : showTree ? '' : r === chosen.to ? 'end' : r in onRoute ? 'on' : '';
    g.setAttribute('class', `node ${kind} ${net.routers[r]?.connected ? '' : 'offline'}`);
    total.textContent = there.status !== 'ok' ? '' : r === chosen.from ? 'start' : `cost ${there.cost}`;
  }

  const path = !showTree && route.status === 'ok' && route.path.length > 1
    ? 'M' + route.path.map(r => place[r].join(' ')).join('L') : '';
  if (path === map.drawn) return;
  // The new route draws itself from start to destination while the old one fades.
  map.oldRoute.setAttribute('d', map.drawn);
  map.route.setAttribute('d', path);
  map.drawn = path;
  if (!calm.matches) {
    map.oldRoute.animate({opacity: [.45, 0]}, {duration: 900, fill: 'forwards'});
    map.route.animate({strokeDashoffset: [1, 0]}, {duration: 900, easing: 'cubic-bezier(.22,1,.36,1)'});
    map.arrows.animate({opacity: [0, 0, 1]}, {duration: 1100});
  }
  map.arrows.replaceChildren(...(path ? hopsOf(route.path) : []).map(([a, b]) => {
    const {a: first, at} = map.links[linkId(a, b)], badge = a === first ? at : 1 - at, spot = badge > .55 ? .3 : .73;
    const [x1, y1] = place[a], [x2, y2] = place[b];
    return svg('path', {d: 'M-4-6 4 0-4 6',
      transform: `translate(${x1 + (x2 - x1) * spot} ${y1 + (y2 - y1) * spot}) rotate(${Math.atan2(y2 - y1, x2 - x1) * 180 / Math.PI})`});
  }));
}

function ripple(name, kind = '', delay = 0) {
  if (!place[name] || calm.matches || document.hidden) return;
  const ring = svg('circle', {class: `ripple ${kind}`, cx: place[name][0], cy: place[name][1], r: 30, opacity: 0});
  map.ripples.append(ring);
  ring.animate({r: [30, 62], opacity: [.9, 0]}, {duration: 1000, delay, easing: 'cubic-bezier(.16,1,.3,1)'}).onfinish = () => ring.remove();
}

// --------------------------------------------------------------------------- moving packets
// A journey is one packet seen by several routers. Its token walks along the reports: at every
// router it waits for that router's own report and then goes where the report says.
const MOST_TOKENS = 14, GIVE_UP = 1500;
const journeys = new Map(), tokens = new Set();
let focus = null, frameAsked = false;

const speed = () => $('slow').checked ? {hop: 1500, rest: 1100} : {hop: 520, rest: 110};
const shapeOf = type => type === 'DATA' ? 'data' : type === 'ACK' ? 'ack' : type ? 'error' : 'forged';

function onPacket(p) {
  const key = [p.type, p.src, p.dst, p.id].join('|');
  let j = journeys.get(key);
  // The same router again without a lower TTL is not a loop but the same packet sent once more.
  if (!j || j.reports.some(r => r.router === p.router && (p.ttl ?? 0) >= (r.ttl ?? 0))) {
    if (j) settle(j);
    j = {key, type: p.type, src: p.src, dst: p.dst, id: p.id ?? '', reports: [], end: null};
    journeys.set(key, j);
    launch(j, p.router);
  }
  j.reports.push(p);
  // By TTL, not by time: hops are so fast that two routers' timestamps can be the wrong way round.
  j.reports.sort((a, b) => (b.ttl ?? 0) - (a.ttl ?? 0) || (a.kind === 'drop') - (b.kind === 'drop'));
  j.heard = performance.now();
  if (p.kind === 'drop' || p.to === p.dst) j.end = p;
}

// Reports of one packet come over several connections, so wait a moment for the late ones.
setInterval(() => {
  const now = performance.now();
  for (const j of [...journeys.values()]) if (now - j.heard > (j.end ? 200 : 2500)) settle(j);
}, 150);

function settle(j) {
  if (journeys.get(j.key) === j) journeys.delete(j.key);
  logJourney(j);
}

function launch(j, seenBy) {
  const entry = entryRouter(j.src) ?? seenBy, source = nameOf(j.src), now = performance.now();
  // Follow one data packet at a time and leave its steps up for a moment. A forged one goes first.
  const follows = j.type ? j.type === 'DATA' && (!focus || (focus.done && now - focus.done > 2500)) : !focus || Boolean(focus.done);
  if (document.hidden || (tokens.size >= MOST_TOKENS && !follows)) return;
  const shape = shapeOf(j.type), size = follows ? 1.35 : 1;
  const icon = {data: 'M-10 0a10 10 0 1 0 20 0a10 10 0 1 0-20 0', forged: 'M-10 0a10 10 0 1 0 20 0a10 10 0 1 0-20 0',
    ack: 'M0-12 12 0 0 12-12 0z', error: 'M-9-9H9V9H-9z'}[shape];
  const token = {j, used: new Set(), at: null, leg: null, since: now, follows,
    el: svg('g', {}, svg('path', {class: `pkt ${shape}`, d: icon, transform: `scale(${size})`}))};
  if (follows) startFocus(token);
  if (place[source] && source !== entry) token.leg = {from: source, to: entry, start: now};
  else token.at = entry;
  tokens.add(token);
  map.packets.append(token.el);
  if (!frameAsked) { frameAsked = true; requestAnimationFrame(frame); }
}

function frame() {
  const now = performance.now();
  for (const token of tokens) step(token, now);
  frameAsked = tokens.size > 0;
  if (frameAsked) requestAnimationFrame(frame);
}

function step(token, now) {
  if (token.leg) {
    const {from, to, start} = token.leg, f = Math.min(1, Math.max(0, (now - start) / speed().hop));
    const eased = calm.matches ? Math.round(f) : f < .5 ? 2 * f * f : 1 - (2 - 2 * f) ** 2 / 2;
    const [x1, y1] = place[from], [x2, y2] = place[to];
    token.el.setAttribute('transform', `translate(${x1 + (x2 - x1) * eased} ${y1 + (y2 - y1) * eased})`);
    if (f < 1) return;
    Object.assign(token, {at: to, leg: null, since: now});
  } else if (place[token.at]) {
    token.el.setAttribute('transform', `translate(${place[token.at].join(' ')})`);
  }
  if (!net.topo.routers.includes(token.at)) {  // it reached the sender or the receiver
    ripple(token.at, shapeOf(token.j.type));
    return finish(token);
  }
  if (token.follows) map.nodes[token.at].g.classList.add('holding');  // the packet is inside, behind the station
  if (now - token.since < speed().rest) return;
  const report = token.j.reports.find(r => r.router === token.at && !token.used.has(r));
  if (!report) {
    if (now - token.since > GIVE_UP) finish(token);
    return;
  }
  token.used.add(report);
  map.nodes[token.at].g.classList.remove('holding');
  if (token.follows) addStep(report);
  if (report.kind === 'drop') {
    ripple(token.at, 'bad');
    return finish(token);
  }
  const to = nameOf(report.to);
  if (!place[to]) return finish(token);
  token.leg = {from: token.at, to, start: now};
}

function finish(token) {
  tokens.delete(token);
  map.nodes[token.at]?.g.classList.remove('holding');
  token.el.remove();
  if (token.follows) endFocus(token);
}

// ---------------------------------------------------------------------- the packet in focus
function startFocus(token) {
  const {j} = token;
  focus = {token, done: null};
  $('steps').replaceChildren();
  $('focusText').textContent = j.type
    ? `Now travelling: a data packet from ${who(j.src)} (${j.src}) to ${who(j.dst)}${who(j.dst) === j.dst ? '' : ` (${j.dst})`}.`
    : `Now travelling: a packet that claims to come from ${who(j.src)} (${j.src}).`;
}

function addStep(report) {
  const lines = report.kind === 'drop' ? {
    forged: ['Checks the signature', 'Wrong key: thrown away'],
    ttl: ['Takes 1 from the TTL', 'TTL is 0: thrown away'],
    no_route: [`Looks up ${report.dst}`, 'No matching row: thrown away'],
    no_host: [`Looks up ${report.dst}`, 'My network, but no such host'],
  }[report.reason] : [
    `${report.dst} matches ${report.match}`,
    net.topo.routers.includes(report.to) ? `Next hop ${report.to}, cost ${linkCost(report.router, report.to)}` : `Hands it to the ${nameOf(report.to)}`,
    `TTL ${report.ttl + 1} → ${report.ttl}`];
  $('steps').append(html('li', {class: report.kind === 'drop' ? 'bad' : ''}, html('b', {}, report.router), lines.map(l => html('span', {}, l))));
}

function endFocus({j}) {
  focus.done = performance.now();
  const {reports, end} = j, real = tripTime(reports), path = reports.map(r => r.router);
  $('focusText').textContent = !end ? `The trail ends after ${path.at(-1)}. The packet was lost on the way.`
    : end.kind === 'drop' ? `${end.router} stopped this packet. The log below says why.`
    : `Delivered along ${arrows(path)} at cost ${costSum(path)}. From the first router to the last it really took ${ms(real)}. The page slows it down so that you can see it.`;
}

// ------------------------------------------------------------------------------------- log
const log = [];  // newest first

function addEntry(kind, mark, t, fields = {}) {
  const entry = {kind, t, last: t, routers: new Set(), title: html('b'), lines: html('div', {class: 'lines'}), ...fields};
  entry.el = html('li', {class: `${kind} ${mark}`},
    html('time', {}, new Date(t * 1000).toLocaleTimeString('en-GB')), html('i', {'aria-hidden': 'true'}),
    html('div', {}, entry.title, entry.lines));
  $('log').prepend(entry.el);
  $('logEmpty').hidden = true;
  log.unshift(entry);
  while (log.length > 60) log.pop().el.remove();
  return entry;
}

function write(entry, title, ...lines) {
  entry.title.textContent = title;
  if (entry === log[0]) {
    $('latest').textContent = `Latest: ${title}`;
    $('latest').hidden = false;
  }
  entry.lines.replaceChildren(...lines.filter(Boolean).map(([label, text]) =>
    html('p', {}, html('span', {class: 'label'}, label), text)));
}

// A router names the cause of every change. Turn that name back into a link, if it is about one.
function causeOf(event) {
  const command = /^link-(up|down)-(.+)-(.+)-\w+$/.exec(event), own = /^(.+)-(timeout|up)-(.+)$/.exec(event);
  if (command) return {state: command[1], ends: [command[2], command[3]], command: true};
  if (own) return {state: own[2] === 'up' ? 'up' : 'down', ends: [own[1], own[3]].sort(), command: false};
  return null;
}

function onNews(n, replay) {
  if (n.kind === 'offline') {
    write(addEntry('routing', 'bad', n.t), `${n.router} stopped reporting`,
      ['What', 'Its program ended, or it lost its connection to this page.'],
      ['Next', `If it is really gone, its neighbours notice after ${net.topo.dead_interval} s without a HELLO and route around it.`]);
    return;
  }
  const cause = causeOf(n.event ?? ''), start = log.find(e => e.start && n.t - e.last < 4);
  if (n.kind === 'state' || (start && !cause?.command && cause?.state !== 'down') || !cause) return onStart(n, start);

  const key = `${linkId(...cause.ends)} ${cause.state}`;
  let entry = log.find(e => e.key === key && n.t - e.last < 8);
  if (!entry) {
    entry = addEntry('routing', cause.state === 'down' ? 'bad' : 'good', n.t, {key, cause, slowest: 0, live: !replay,
      pair: [chosen.from, chosen.to].join(), before: routeNow, after: routeNow});
  }
  entry.last = n.t;
  if (n.kind === 'route_update') {
    entry.routers.add(n.router);
    entry.slowest = Math.max(entry.slowest, n.ms);
    // The change spreads in milliseconds. Shown 8 times slower, you can see who learned it first.
    if (!replay) ripple(n.router, '', Math.min(2000, (n.t - entry.t) * 8000));
  }
  writeLink(entry);
}

function writeLink(entry) {
  const {cause, routers, slowest, before, after} = entry, name = link(cause.ends), down = cause.state === 'down';
  const moved = entry.live && before && after && before.path.join() !== after.path.join();
  write(entry, down ? `Link ${name} went down` : `Link ${name} is back`,
    ['What', down ? (cause.command ? 'You cut it with a command, so both routers knew at once.'
      : `It went silent. After ${net.topo.dead_interval} s without a HELLO the router gave it up.`)
      : (cause.command ? 'You restored it with a command. It counts as working once the two routers hear a HELLO again.'
        : 'The two routers hear each other again.')],
    ['Then', routers.size ? `${routers.size} of ${net.topo.routers.length} routers changed their tables, the last one after ${ms(slowest)}.`
      : 'No router had to change its table.'],
    moved && after.status === 'ok' && ['Result', `${after.path[0]} to ${after.path.at(-1)} now goes ${arrows(after.path)}`
      + (before.status === 'ok' ? ` instead of ${arrows(before.path)} (cost ${before.cost}).` : '.')],
    moved && after.status === 'ok' && ['Why', whyChosen(after.path)],
    moved && after.status !== 'ok' && ['Result', `${before.path[0]} has no working way to that destination any more.`]);
}

function onStart(n, entry) {
  entry ??= addEntry('routing', 'good', n.t, {start: true, links: new Set(), updates: 0});
  entry.last = n.t;
  entry.routers.add(n.router);
  if (n.kind === 'neighbor') entry.links.add(linkId(n.router, n.nbr));
  if (n.kind === 'route_update') entry.updates++;
  const {routers, links, updates} = entry;
  if (links.size) write(entry, 'The network started', ['What', `${plural(routers.size, 'router')} found their neighbours by sending HELLOs.`],
    ['Then', `They shared what they know and built their tables. The last change came ${ms((entry.last - entry.t) * 1000)} after the first report.`]);
  else if (updates) write(entry, `${list([...routers])} updated ${routers.size > 1 ? 'their tables' : 'its table'}`, ['Why', 'Old information about the network ran out.']);
  else write(entry, `${plural(routers.size, 'router')} connected to this page`, ['What', `${list([...routers].sort())} sent their current tables.`]);
}

// One line per packet would bury everything else, so packets on the same route share an entry.
function logJourney(j) {
  const {end, reports, id} = j, path = reports.map(r => r.router), t = Math.min(...reports.map(r => r.t));
  const latest = log.find(e => e.kind === 'packets'), near = latest && t - latest.last < 5 && log.indexOf(latest) === 0;
  const again = mark => near && latest.mark === mark ? latest : null;
  const probe = id.startsWith('probe-');

  if (end?.kind === 'drop' && end.reason === 'ttl' && probe || (probe && j.type === 'DATA' && end && latest?.mark === 'trace')) {
    const entry = again('trace') ?? addEntry('packets', 'info', t, {mark: 'trace', found: []});
    entry.last = t;
    entry.found.push(end.kind === 'drop' ? end.router : nameOf(j.dst));
    write(entry, `Traceroute found ${arrows(entry.found)}`,
      ['What', 'You sent probes with TTL 1, 2, 3 and so on. Each one dies one router further, and that router reports back.'],
      ['Why', 'It shows the real route without asking any router for its table.']);
  } else if (end?.kind === 'drop') {
    const key = `${end.reason} ${end.router} ${j.dst}`, entry = again(key) ?? addEntry('packets', 'bad', t, {mark: key, count: 0});
    entry.last = t;
    entry.count++;
    const times = entry.count > 1 ? ` (${entry.count} times)` : '';
    const [title, what, why] = {
      forged: [`${end.router} rejected a forged packet`, `It claimed to come from ${who(j.src)}, but its signature (HMAC) was not made with the shared key.`,
        `${end.router} checks the signature before anything else, so the packet never reached another router and got no answer.`],
      ttl: [`${end.router} threw a packet away: TTL reached 0`, `It had passed too many routers on its way to ${j.dst}.`, 'The TTL limit stops packets that go round in a loop.'],
      no_route: [`${end.router} has no route to ${j.dst}`, 'No row of its table matches, so it dropped the packet and told the sender.', 'A cut link can leave part of the network out of reach.'],
      no_host: [`${end.router} knows no host ${j.dst}`, `The packet went ${arrows(path)}. ${end.router} owns that network, but nobody has this address.`,
        'Routing only finds the right network. The last router has to find the host, and it told the sender that there is none.'],
    }[end.reason];
    write(entry, title + times, ['What', what], ['Why', why]);
  } else if (j.type === 'ACK' && end) {
    const entry = log.find(e => e.ids?.has(id));
    if (entry) { entry.confirmed++; writeRun(entry); }
  } else if (j.type === 'DATA' && end) {
    const mark = arrows(path), entry = again(mark) ?? addEntry('packets', 'info', t, {mark, ids: new Set(), confirmed: 0, count: 0,
      why: whyChosen(path), path});
    Object.assign(entry, {last: t, count: entry.count + 1, real: tripTime(reports), dst: j.dst, src: j.src});
    entry.ids.add(id);
    writeRun(entry);
  } else if (!end && j.type) {
    const entry = again('lost') ?? addEntry('packets', 'bad', t, {mark: 'lost', count: 0});
    entry.last = t;
    entry.count++;
    write(entry, entry.count > 1 ? `${entry.count} packets did not arrive` : 'A packet did not arrive',
      ['What', `${path.at(-1)} sent the last one on to ${reports.at(-1).to}, and nobody reported it after that.`],
      ['Why', 'It was lost on the link, or the network is so busy that routers skip some reports.']);
  }
}

function writeRun(entry) {
  const {count, confirmed, src, dst, path, real, why} = entry;
  write(entry, `${plural(count, 'packet')} delivered from ${nameOf(src)} to ${nameOf(dst)}`,
    ['Route', arrows(path)], ['Why', why],
    ['Receipt', confirmed >= count ? (count === 1 ? 'The receiver confirmed it with an ACK.' : `${count === 2 ? 'Both' : `All ${count}`} were confirmed with an ACK.`)
      : `${confirmed} of ${count} confirmed with an ACK so far.`],
    ['Time', `${ms(real)} from the first router to the last${count > 1 ? ' for the latest packet' : ''}.`]);
}

// ------------------------------------------------------------------ text around the map
function drawText(route) {
  const {from, to} = chosen, {routers, links, prefixes} = net.topo, prefix = prefixes[to];
  const online = routers.filter(r => net.routers[r]?.connected), down = links.filter(([a, b]) => linkState(a, b) === 'down');
  const up = links.filter(([a, b]) => linkState(a, b) === 'up'), mode = Object.values(net.routers)[0]?.mode;
  const missing = routers.filter(r => !online.includes(r));
  const through = route.path.slice(1, -1), ok = route.status === 'ok';
  const way = through.length ? `through ${list(through)}` : 'directly';

  const trouble = down.length ? `L${areDown(down).slice(1)}. ` : missing.length ? `${list(missing)} ${missing.length > 1 ? 'are' : 'is'} not reporting. ` : '';
  $('headline').textContent = trouble + (from === to ? `${from} is both start and destination.`
    : ok ? `${from} ${trouble ? 'still ' : ''}reaches ${to} ${way}, at cost ${route.cost}.` : `${from} cannot reach ${to} right now.`);
  $('band').className = trouble ? 'trouble' : '';
  $('facts').replaceChildren(html('li', {}, `${online.length} of ${routers.length} routers`), html('li', {}, `${up.length} of ${links.length} links`),
    html('li', {}, mode === 'dv' ? 'Distance vector (Bellman-Ford)' : 'Link state (Dijkstra)'), html('li', {id: 'delay'}, delayText));
  $('treeLabel').textContent = `All routes from ${from}`;
  $('lead').textContent = chosen.view === 'tree'
    ? `This is the shortest-path tree of ${from}: its cheapest way to every other router, with the total cost next to each one. The routing table of ${from} is this picture written as a list. Every router has its own tree, so click another one to compare.`
    : `Many ways lead from ${from} to ${to}. Every link has a cost, and the routers use the way with the lowest total. That is the blue line. Click any router to start from there.`;
  $('map').setAttribute('aria-label', `Network map. ${$('headline').textContent}`);

  // Why this route?
  $('whyTitle').textContent = `Why does ${from} reach ${to} this way?`;
  const all = from === to ? [] : allRoutes(from, to);
  $('whyText').textContent = from === to ? 'Choose two different routers.' : ok ? whyChosen(route.path)
    : route.status === 'loop' ? `The tables send the packet in a circle: ${arrows(route.path)}. Its TTL will stop it. The routers are still recalculating.`
    : 'No table leads there at the moment. Every way crosses a broken link, or the routers are still learning.';
  let sum = 0;
  $('itinerary').replaceChildren(...(ok && from !== to ? route.path : []).map((r, i) => {
    const next = route.path[i + 1], cost = next ? linkCost(r, next) : 0;
    const crosses = next && machineOf(r) !== machineOf(next) ? ', across the Linux router' : '';
    const item = html('li', {}, html('b', {}, r), html('span', {}, next ? `Its table says: for ${prefix}, go to ${next}${crosses}. Link cost ${cost}.`
      : `Owns ${prefix}. Arrived.`), html('span', {class: 'num'}, i ? `total ${sum}` : 'total 0'));
    sum += cost;
    return item;
  }));
  const same = r => r.path.join() === route.path.join();
  const others = [...all.filter(r => !r.broken.length).slice(0, 5), ...all.filter(r => r.broken.length && r.cost <= (route.cost ?? Infinity)).slice(0, 2)]
    .sort((a, b) => a.cost - b.cost || same(b) - same(a));
  $('othersTitle').hidden = !others.length;
  $('others').tBodies[0].replaceChildren(...others.map(r => {
    const verdict = r.broken.length ? `${list(r.broken.map(link))} down` : same(r) ? 'used' : ok && r.cost === route.cost ? 'same cost' : ok ? `${r.cost - route.cost} more` : '';
    return html('tr', {class: r.broken.length ? 'broken' : same(r) ? 'used' : ''},
      html('td', {}, arrows(r.path), html('small', {}, costSum(r.path))), html('td', {class: 'num'}, verdict));
  }));

  $('howFound').textContent = mode === 'dv'
    ? 'Every router does, on its own. With distance vector (the idea behind RIP) each one tells only its neighbours: "I can reach these networks at these costs". A router adds the cost of the link to that neighbour and keeps the cheapest offer. That is the Bellman-Ford rule.'
    : 'Every router does, on its own. With link state (the idea behind OSPF) each one floods a list of its links to all others, so everybody holds the same map. Then each router runs Dijkstra\'s algorithm on that map with itself as the start.';
  $('howBroken').textContent = `Neighbours send each other a HELLO every second. When a link is cut by command, or no HELLO comes for ${net.topo.dead_interval} seconds, the router tells the others, and all of them recalculate. Traffic then takes the next best way. The rings on the map show which router changed its table, and the log shows how long it took.`;
}

// ---------------------------------------------------------------------------- routing table
const lately = {};  // router -> {prefix: {was, until}}, to mark rows that just changed

function noteChanges(old, now) {
  for (const [r, {routes}] of Object.entries(now)) {
    if (!old[r]) continue;
    for (const prefix of new Set([...Object.keys(routes), ...Object.keys(old[r].routes)])) {
      const was = old[r].routes[prefix], is = routes[prefix];
      if (String(was) !== String(is)) (lately[r] ??= {})[prefix] = {was: lately[r]?.[prefix]?.was ?? was, until: Date.now() + 12000};
    }
  }
}

function drawTable() {
  const {from, to} = chosen, {prefixes, routers} = net.topo, routes = net.routers[from]?.routes ?? {};
  const owner = prefix => routers.find(r => prefixes[r] === prefix);
  $('tableTitle').textContent = `Routing table of ${from}`;
  $('tableText').textContent = `All that ${from} looks at when a packet comes in: find the row for the destination, hand the packet to the next hop. Click a row to see that route.`;
  const rows = [...new Set([...Object.values(prefixes), ...Object.keys(routes)])];
  $('table').tBodies[0].replaceChildren(...rows.map(prefix => {
    const [next, cost] = routes[prefix] ?? [], r = owner(prefix), change = lately[from]?.[prefix];
    const recent = change && change.until > Date.now();
    const where = next === 'LOCAL' ? 'here' : next === 'HOST' ? 'attached host' : next ?? 'no route';
    return html('tr', {class: `${prefix === prefixes[to] ? 'chosen' : ''} ${recent ? 'changed' : ''}`, onclick: r ? () => choose({to: r}) : null},
      html('td', {}, r ? html('button', {type: 'button'}, `${r} `, html('small', {}, prefix)) : html('small', {}, `${nameOf(prefix.split('/')[0])} ${prefix}`)),
      html('td', {}, where, recent ? html('small', {}, change.was ? `was ${change.was[0]}, cost ${change.was[1]}` : 'new') : ''),
      html('td', {class: 'num'}, cost ?? ''));
  }));
}

// -------------------------------------------------------------------------------- commands
let commandsShown = '';

function drawCommands(route) {
  const down = net.topo.links.filter(([a, b]) => linkState(a, b) === 'down');
  const hops = route.status === 'ok' ? hopsOf(route.path) : [];
  const cut = hops.find(([a, b]) => machineOf(a) !== machineOf(b)) ?? hops[0];
  const items = [
    ...down.map(([a, b]) => [`--restore-link ${a} ${b}`, `Bring link ${a}-${b} back`, 'The routers find the cheaper way again and traffic returns to it.']),
    ['--send "hello" --count 20 --interval 0.5', 'Send 20 packets', 'Yellow dots go from the sender to the receiver. Green diamonds bring the receipts back.'],
    cut && [`--break-link ${cut.join(' ')}`, `Cut link ${link(cut)}, which is in use now`, 'The link turns red, rings show who recalculates, and the blue line moves.'],
    ['--traceroute', 'Ask for the route', 'Each router on the way answers in turn.'],
    ['--send-tampered "evil"', 'Send a forged packet', 'The first router sees the wrong signature and throws it away.'],
    ['--send "hello" --dst 10.200.5.77 --retries 0', 'Write to a host that does not exist', 'R5 owns that network and answers with an error.'],
    ['--send-file README.md --timeout 0.5', 'Send a file', 'It travels in numbered pieces, and each one is confirmed.'],
  ].filter(Boolean);
  const now = JSON.stringify(items);
  if (now === commandsShown) return;
  commandsShown = now;
  $('commands').replaceChildren(...items.map(([options, title, effect]) => {
    const code = html('code', {}, `./scripts/send.sh ${options}`);
    return html('li', {}, html('b', {}, title), html('p', {}, effect), html('div', {class: 'command'}, code,
      html('button', {type: 'button', onclick: e => copy(code, e.target)}, 'Copy')));
  }));
}

async function copy(code, button) {
  try {
    await navigator.clipboard.writeText(code.textContent);
    button.textContent = 'Copied';
  } catch {  // browsers allow the clipboard only on localhost and https
    getSelection().selectAllChildren(code);
    button.textContent = 'Selected';
  }
  setTimeout(() => { button.textContent = 'Copy'; }, 1500);
}

// ------------------------------------------------------------------------ putting it together
let routeNow = null;  // the chosen route as last drawn

function draw() {
  const route = follow(chosen.from, chosen.to);
  drawMap(route);
  drawText(route);
  drawTable();
  drawCommands(route);
  routeNow = route;
}

function choose(change) {
  Object.assign(chosen, change);
  $('from').value = chosen.from;
  $('to').value = chosen.to;
  history.replaceState(null, '', `#${chosen.from}-${chosen.to}`);
  draw();
}

function start(topology) {
  net.topo = topology;
  const {routers, endpoints} = topology, [a, b] = location.hash.slice(1).split('-');
  chosen.from = [chosen.from, a, endpoints.sender?.router].find(r => routers.includes(r)) ?? routers[0];
  chosen.to = [chosen.to, b, endpoints.receiver?.router].find(r => routers.includes(r)) ?? routers.at(-1);
  for (const [id, value] of [['from', chosen.from], ['to', chosen.to]]) {
    $(id).replaceChildren(...routers.map(r => new Option(r, r)));
    $(id).value = value;
  }
  log.length = 0;
  journeys.clear();
  $('log').replaceChildren();
  $('logEmpty').hidden = false;
  $('latest').hidden = true;
  if (!focus) $('focusText').textContent = 'Waiting for a packet. Send one with a command from "Try it" and every step appears here.';
  buildMap();
}

$('from').onchange = e => choose({from: e.target.value});
$('to').onchange = e => choose({to: e.target.value});
$('swap').onclick = () => choose({from: chosen.to, to: chosen.from});
document.querySelectorAll('[name=view]').forEach(input => { input.onchange = () => choose({view: input.value}); });
document.querySelectorAll('[name=filter]').forEach(input => { input.onchange = () => { $('log').dataset.filter = input.value; }; });
portrait.onchange = () => { if (net.topo) { buildMap(); draw(); } };

// Monitor clock minus browser clock, from the fastest of five round trips.
let offset = null, delays = [], delayText = '';
async function syncClock() {
  let best = Infinity;
  for (let i = 0; i < 5; i++) {
    const t0 = Date.now(), server = await (await fetch('time', {cache: 'no-store'})).json() * 1000, t1 = Date.now();
    if (t1 - t0 < best) { best = t1 - t0; offset = server - (t0 + t1) / 2; }
  }
}
const sync = () => syncClock().catch(() => {});  // the monitor is away: try again next time
sync();
setInterval(sync, 10000);

function measureDelay(events) {
  if (!events.length || offset === null) return;
  const now = Date.now() + offset;
  delays = delays.concat(events.map(t => now - t * 1000)).slice(-200);
  const median = [...delays].sort((a, b) => a - b)[delays.length >> 1];
  delayText = `${Math.max(0, median).toFixed(0)} ms behind live`;
  const item = $('delay');
  item.textContent = delayText;
  item.title = `Median time from an event in a router to this screen, over ${delays.length} events. Clock gap of ${offset.toFixed(0)} ms corrected.`;
}

let drawnState = '';
const source = new EventSource('events');
source.onmessage = e => {
  const m = JSON.parse(e.data), first = Boolean(m.topology), state = JSON.stringify(m.routers);
  if (first) start(m.topology);
  else noteChanges(net.routers, m.routers);
  net.routers = m.routers;
  m.news.forEach(n => onNews(n, first));
  if (first || state !== drawnState) {
    drawnState = state;
    draw();
    // A link change is followed by table changes: keep its entry up to date with where traffic goes,
    // until the next routing event. What happens after that has another cause.
    const entry = log.find(x => x.kind === 'routing');
    if (entry?.live && entry.pair === [chosen.from, chosen.to].join() && Date.now() / 1000 + (offset ?? 0) / 1000 - entry.last < 5) { entry.after = routeNow; writeLink(entry); }
    setTimeout(() => { if (net.topo) drawTable(); }, 12100);  // the "was" notes run out
  }
  m.packets.sort((a, b) => a.t - b.t).forEach(onPacket);
  measureDelay(m.events);
};
// Without the monitor nothing on screen is known to be true any more, so grey it out.
source.onerror = () => {
  net.routers = {};
  drawnState = '';
  if (net.topo) draw();
  $('band').className = 'trouble';
  $('headline').textContent = 'The monitor is not answering. Start the lab with ./scripts/run_telemetry.sh. This page reconnects by itself.';
};
