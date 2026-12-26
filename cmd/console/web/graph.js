// Draws how things are connected, in columns from left to right
import { ago, h } from './dom.js';
import { icon, svg } from './icons.js';

const nodeHeight = 60;
const minWidth = 156; // the ID of a CVE fits
const rowGap = 18;
const padding = 20;
const headingHeight = 34;
const kinds = {
  cluster: 'Cluster', workload: 'Workload', machine: 'Machine', image: 'Image', program: 'Program', cve: 'CVE', alert: 'Alert',
  file: 'File', connection: 'Connection', update: 'Update', more: 'Left out here',
};
const linkText = { cluster: 'Open the clusters', workload: 'Open in Runtime', machine: 'Open in Runtime', alert: 'Open the alert', cve: 'Read about this CVE', more: 'Show them' };

// relation names what connects two nodes
function relation(from, to) {
  switch (to.kind) {
    case 'cve': return 'has';
    case 'alert': return 'raised';
    case 'file': case 'connection': return 'used';
    case 'update': return 'fixed by';
    case 'image': return from.kind === 'workload' ? 'runs' : '';
    case 'workload': return from.kind === 'image' ? 'also in' : '';
    default: return '';
  }
}

// connections returns the pairs of nodes that follow each other in a route
function connections(routes) {
  const edges = new Map();
  for (const route of routes) {
    for (let i = 1; i < route.nodes.length; i++) {
      const [from, to] = [route.nodes[i - 1], route.nodes[i]];
      const key = JSON.stringify([from, to]);
      const edge = edges.get(key) || { key, from, to, quiet: true };
      edge.quiet = edge.quiet && Boolean(route.quiet);
      edges.set(key, edge);
    }
  }
  return [...edges.values()];
}

// arrange decides which node is above which and how far down they are. Where a
// connection passes a column, it gets a place of its own there, so that it never
// runs behind a node.
function arrange(nodes, edges) {
  const items = new Map(nodes.map((n) => [n.id, { column: n.column, height: nodeHeight, y: 0, left: [], right: [] }]));
  for (const edge of edges) {
    const [from, to] = [items.get(edge.from), items.get(edge.to)];
    edge.way = [from];
    for (let column = from.column + 1; column < to.column; column++) {
      const pass = { column, height: 10, y: 0, left: [], right: [] };
      items.set(`${edge.key} ${column}`, pass);
      edge.way.push(pass);
    }
    edge.way.push(to);
    for (let i = 1; i < edge.way.length; i++) {
      edge.way[i - 1].right.push(edge.way[i]);
      edge.way[i].left.push(edge.way[i - 1]);
    }
  }
  const columns = [];
  for (const item of items.values()) (columns[item.column] ||= []).push(item);
  const filled = columns.filter(Boolean);
  const mean = (list) => list.reduce((sum, item) => sum + item.y, 0) / list.length;
  for (const column of filled) column.forEach((item, i) => { item.y = i * (nodeHeight + rowGap); });

  for (let round = 0; round < 24; round++) {
    const side = round % 2 ? 'right' : 'left';
    for (const column of round % 2 ? filled.toReversed() : filled) {
      const last = round >= 18; // finally, in the middle of all neighbors
      const wanted = new Map(column.map((item) => {
        const near = last ? [...item.left, ...item.right] : item[side];
        return [item, near.length ? mean(near) : item.y];
      }));
      if (round < 12) column.sort((a, b) => wanted.get(a) - wanted.get(b));
      spread(column, wanted);
    }
  }
  const top = Math.min(...[...items.values()].map((item) => item.y - item.height / 2));
  for (const item of items.values()) item.y -= top;
  return { items, height: Math.max(...[...items.values()].map((item) => item.y + item.height / 2)), columns: columns.length };
}

// spread puts the items of a column as near to where they belong as possible
// without overlap. Items that push each other move together as a block.
function spread(column, wanted) {
  const blocks = [];
  let offset = 0;
  column.forEach((item, i) => {
    if (i > 0) offset += (column[i - 1].height + item.height) / 2 + rowGap;
    let block = { items: [[item, offset]], sum: wanted.get(item) - offset };
    while (blocks.length && blocks.at(-1).sum / blocks.at(-1).items.length > block.sum / block.items.length) {
      const before = blocks.pop();
      block = { items: [...before.items, ...block.items], sum: before.sum + block.sum };
    }
    blocks.push(block);
  });
  for (const { items, sum } of blocks) for (const [item, at] of items) item.y = sum / items.length + at;
}

// graphView draws a graph with the details of the selected node below it. With
// focus, everything that is not on a way through the selected node is dimmed.
export function graphView({ headings = [], focus = false, aside }) {
  let graph = { nodes: [], routes: [] };
  let selected;
  let text = '';
  const canvas = h('div', { class: 'canvas' });
  const box = h('section', { class: 'panel graph', 'aria-label': 'Connections' }, canvas);
  const details = h('section', { class: 'panel details', 'aria-live': 'polite' });
  const element = h('div', { class: 'graphview' }, box, h('div', { class: 'columns' }, details, aside));
  let edges = [];
  let places;
  let width = 0;
  let reveal = false; // scroll to the selected node

  new ResizeObserver(() => {
    if (box.clientWidth !== width) draw();
  }).observe(box);

  function show(next, initial) {
    const nextText = JSON.stringify(next);
    if (nextText === text) return;
    text = nextText;
    graph = next;
    if (!graph.nodes.some((n) => n.id === selected)) selected = graph.nodes.some((n) => n.id === initial) ? initial : undefined;
    reveal ||= !places;
    edges = connections(graph.routes);
    places = graph.nodes.length ? arrange(graph.nodes, edges) : undefined;
    draw();
    describe();
  }

  function draw() {
    width = box.clientWidth;
    box.hidden = !places;
    if (!places || !width) return;
    const focused = canvas.contains(document.activeElement) && document.activeElement.dataset.id;
    const count = places.columns;
    const gap = Math.max(40, Math.min(72, (width - 2 * padding - count * minWidth) / Math.max(count - 1, 1)));
    const nodeWidth = Math.max(minWidth, Math.min(216, (width - 2 * padding - (count - 1) * gap) / count));
    const total = 2 * padding + count * nodeWidth + (count - 1) * gap;
    const start = padding + Math.max(0, (width - total) / 2);
    const top = padding + (headings.length ? headingHeight : 0);
    const x = (column) => start + column * (nodeWidth + gap);

    const byID = new Map(graph.nodes.map((n) => [n.id, n]));
    const through = graph.routes.filter((r) => !focus || !selected || r.nodes.includes(selected));
    const litNodes = new Set(through.flatMap((r) => r.nodes));
    const litEdges = new Set(connections(through).map((e) => e.key));

    const lines = [];
    const labels = [];
    // The quiet ones first, so that the others are drawn over them
    for (const edge of [...edges].sort((a, b) => b.quiet - a.quiet)) {
      const { way } = edge;
      let d = `M${x(way[0].column) + nodeWidth} ${top + way[0].y}`;
      for (let i = 1; i < way.length; i++) {
        const [left, right] = [x(way[i].column) - gap, x(way[i].column)];
        const [from, to] = [top + way[i - 1].y, top + way[i].y];
        d += `C${left + gap / 2} ${from} ${left + gap / 2} ${to} ${right} ${to}`;
        if (i < way.length - 1) d += `H${right + nodeWidth}`;
      }
      const dim = litEdges.has(edge.key) ? '' : ' dim';
      lines.push(svg('path', { d, class: `${edge.quiet ? 'quiet' : 'hot'}${dim}` }));
      const name = !focus && relation(byID.get(edge.from), byID.get(edge.to));
      if (name) {
        const [before, end] = way.slice(-2);
        const label = h('span', { class: 'relation' }, name);
        Object.assign(label.style, { left: `${x(end.column) - gap / 2}px`, top: `${top + (before.y + end.y) / 2}px` });
        labels.push(label);
      }
    }

    const boxes = [...graph.nodes].sort((a, b) => a.column - b.column || places.items.get(a.id).y - places.items.get(b.id).y).map((n) => {
      const button = h('button', {
        class: `node ${n.kind}${litNodes.has(n.id) ? '' : ' dim'}`, 'aria-pressed': String(n.id === selected), 'data-id': n.id,
        title: n.title, onclick: () => select(n.id),
      }, icon(n.kind), h('span', {}, h('strong', {}, n.title), n.subtitle && h('small', {}, n.subtitle)));
      Object.assign(button.style, { left: `${x(n.column)}px`, top: `${top + places.items.get(n.id).y - nodeHeight / 2}px`, width: `${nodeWidth}px` });
      return button;
    });
    const titles = headings.slice(0, count).map((title, i) => {
      const heading = h('span', { class: 'heading' }, title);
      heading.style.left = `${x(i)}px`;
      return heading;
    });
    Object.assign(canvas.style, { width: `${Math.max(total, width)}px`, height: `${top + places.height + padding}px` });
    canvas.replaceChildren(svg('svg', { 'aria-hidden': 'true' }, ...lines), ...titles, ...labels, ...boxes);
    if (focused) boxes.find((b) => b.dataset.id === focused)?.focus();
    const chosen = reveal && byID.get(selected);
    if (chosen) {
      const left = x(chosen.column);
      if (left < box.scrollLeft || left + nodeWidth > box.scrollLeft + width) box.scrollLeft = left + nodeWidth + padding - width;
    }
    reveal = false;
  }

  function select(id) {
    selected = focus && id === selected ? undefined : id;
    reveal = true;
    draw();
    describe();
  }

  function describe() {
    const byID = new Map(graph.nodes.map((n) => [n.id, n]));
    const node = byID.get(selected);
    element.dispatchEvent(new CustomEvent('select', { detail: new Set(graph.routes.filter((r) => !node || r.nodes.includes(node.id)).map((r) => r.risk)) }));
    if (!node) {
      details.replaceChildren(h('p', { class: 'muted' }, 'Select a box to see its details.'));
      return;
    }
    const near = [...new Set(edges.flatMap((e) => (e.from === node.id ? [e.to] : e.to === node.id ? [e.from] : [])))].map((id) => byID.get(id));
    const outside = node.link?.startsWith('https://');
    details.replaceChildren(
      h('div', {}, h('p', { class: 'muted small' }, kinds[node.kind]), h('h2', {}, node.title)),
      h('dl', { class: 'pairs' }, node.facts.map((f) => h('div', {}, h('dt', {}, f.label), h('dd', { class: f.code && 'mono' }, f.time ? ago(f.time) : f.value)))),
      ...(node.link ? [h('p', {}, h('a', { href: node.link, ...(outside && { target: '_blank', rel: 'noreferrer' }) }, linkText[node.kind] || 'Open'))] : []),
      h('div', { class: 'near' }, h('p', { class: 'muted small' }, 'Connected to'),
        h('div', { class: 'row' }, near.map((n) => h('button', { onclick: () => select(n.id) }, icon(n.kind), n.title)))));
  }

  return { element, show };
}
