// The cluster that Overview, Risks, Map, Alerts and Runtime are limited to
import { h } from './dom.js';

let known = [];

const select = h('select', { id: 'scope', onchange: () => window.dispatchEvent(new Event('scope')) }, h('option', { value: '' }, 'All clusters'));

export const scopeControl = h('div', { class: 'scope' }, h('label', { for: 'scope' }, 'Cluster'), select);

export const scope = () => select.value;

// learnClusters offers clusters that an answer of the server mentioned
export function learnClusters(names) {
  const all = [...new Set([...known, ...names.filter(Boolean)])].sort();
  if (all.length === known.length) return;
  known = all;
  const chosen = select.value;
  select.replaceChildren(h('option', { value: '' }, 'All clusters'), ...known.map((name) => h('option', { value: name }, name)));
  select.value = chosen;
}

export function resetScope() {
  known = [];
  select.replaceChildren(h('option', { value: '' }, 'All clusters'));
}
