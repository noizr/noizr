import { ago, api, h } from './dom.js';
import { graphView } from './graph.js';
import { icon, level } from './icons.js';
import { learnClusters, scope } from './scope.js';

// riskList shows risks with what is connected in each
export function riskList(risks) {
  return h('ul', { class: 'panel risklist' }, risks.map((r) => h('li', {}, h('a', { href: `#/risks/${r.id}`, 'data-severity': r.severity },
    h('span', { class: 'severity' }, level(r.severity), r.severity),
    h('span', { class: 'what' }, h('span', { class: 'title' }, r.title),
      h('span', { class: 'chain' }, r.chain.map((c, i) => [i > 0 && h('i', { 'aria-hidden': 'true' }), h('span', {}, icon(c.kind), c.text)]))),
    r.lastSeen && h('span', { class: 'muted small when' }, ago(r.lastSeen))))));
}

export function noRisks() {
  return h('div', { class: 'panel empty' }, h('h3', {}, 'No risks right now'),
    h('p', {}, 'Alerts that need a review and running programs with a critical CVE show up here.'));
}

// blindNote says where risks can stay unseen
export function blindNote(blind) {
  const clusters = blind.filter((name) => !scope() || name === scope());
  return clusters.length > 0 && h('p', { class: 'callout' }, `noizr does not see all running processes in ${clusters.join(', ')}. There it only finds CVEs in programs that alerted. To change this, set `,
    h('code', {}, 'processes.enabled'), ' for the agent.');
}

export function risksPage(id) {
  return id ? riskPage(id) : listPage();
}

function listPage() {
  const body = h('div', { class: 'stack' });
  async function refresh() {
    const { risks, total, clusters, blind } = await api('GET', `/risks?${new URLSearchParams({ cluster: scope() })}`);
    learnClusters(clusters);
    body.replaceChildren(...[blindNote(blind), risks.length ? riskList(risks) : noRisks(),
      total > risks.length && h('p', { class: 'muted' }, `The ${risks.length} most urgent of ${total.toLocaleString('en')}.`)].filter(Boolean));
  }
  return {
    element: h('div', { class: 'page' }, h('div', {}, h('h1', {}, 'Risks'),
      h('p', { class: 'muted' }, 'Findings that belong together: what runs, which CVEs are in it, and what Falco saw it do.')), body),
    refresh,
  };
}

function riskPage(id) {
  const intro = h('header', { class: 'intro' });
  const aside = h('section', { class: 'explain' });
  const view = graphView({ aside });
  const element = h('div', { class: 'page' }, h('p', {}, h('a', { href: '#/risks' }, 'All risks')), intro);

  async function refresh() {
    let answer;
    try {
      answer = await api('GET', `/risks/${encodeURIComponent(id)}`);
    } catch (error) {
      if (error.status !== 404) throw error;
      view.element.remove();
      intro.replaceChildren(h('div', { class: 'panel empty' }, h('p', {}, error.message)));
      return;
    }
    const { risk, graph, meaning, advice, fromAI, clusters } = answer;
    learnClusters(clusters);
    if (!view.element.isConnected) element.append(view.element);
    intro.dataset.severity = risk.severity;
    intro.replaceChildren(h('h1', {}, risk.title),
      h('div', { class: 'reasons' }, h('span', { class: 'severity' }, `${risk.severity} because of`),
        risk.reasons.map((reason, i) => [i > 0 && h('span', { class: 'muted' }, '+'), h('span', { class: 'reason' }, reason)])));
    // The finding at the end of the chain says the most
    const last = risk.chain.at(-1);
    view.show(graph, graph.nodes.find((n) => n.kind === last.kind && n.title === last.text)?.id);
    aside.replaceChildren(...[
      meaning && h('div', {}, h('h2', {}, 'What this means'), h('p', { class: 'prose' }, meaning)),
      advice.length > 0 && h('div', {}, h('h2', {}, 'What to do'),
        advice.length === 1 ? h('p', { class: 'prose' }, advice[0]) : h('ol', {}, advice.map((step) => h('li', { class: 'prose' }, step)))),
      fromAI && h('p', { class: 'muted small' }, 'Written by the AI from the events. Check it before you act.'),
    ].filter(Boolean));
  }
  return { element, refresh };
}

export function mapPage() {
  const partOf = h('section', { class: 'explain' });
  const view = graphView({ focus: true, headings: ['Clusters', 'Workloads', 'Images', 'Programs', 'CVEs and alerts'], aside: partOf });
  const body = h('div', { class: 'stack' });
  const note = h('p', { class: 'muted' });
  let risks = [];

  view.element.addEventListener('select', ({ detail }) => {
    const shown = risks.filter((r) => detail.has(r.id));
    partOf.replaceChildren(h('h2', {}, shown.length === risks.length ? 'All risks in the map' : 'Risks it is part of'), riskList(shown));
  });

  async function refresh() {
    const answer = await api('GET', `/map?${new URLSearchParams({ cluster: scope() })}`);
    learnClusters(answer.clusters);
    ({ risks } = answer);
    note.textContent = `${answer.total > risks.length ? `The ${risks.length} most urgent of ${answer.total} risks.` : 'Everything behind the current risks.'} Select a box to see only what it is connected to.`;
    if (risks.length === 0) {
      body.replaceChildren(noRisks());
      return;
    }
    if (!view.element.isConnected) body.replaceChildren(view.element);
    view.show(answer.graph);
  }
  return { element: h('div', { class: 'page wide' }, h('div', {}, h('h1', {}, 'Map'), note), body), refresh };
}
