import { api, h, number, state } from './dom.js';
import { clusterStatus } from './clusters.js';
import { svg } from './icons.js';
import { blindNote, noRisks, riskList } from './risks.js';
import { learnClusters, scope } from './scope.js';

const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';

export function overviewPage() {
  const flow = h('div', { class: 'flow' });
  const risks = h('div', { class: 'stack' });
  const clusterList = h('ul', { class: 'panel clusterlist' });
  const chart = alertChart();

  async function refresh() {
    const [answer, { clusters }] = await Promise.all([
      api('GET', `/overview?${new URLSearchParams({ cluster: scope(), zone })}`), api('GET', '/clusters')]);
    learnClusters(answer.clusters);
    flow.replaceChildren(...drawFlow(answer.numbers, answer.total));
    risks.replaceChildren(...[answer.risks.length ? riskList(answer.risks) : noRisks(),
      answer.total > answer.risks.length && h('p', {}, h('a', { href: '#/risks' }, `Show all ${answer.total.toLocaleString('en')} risks`)),
      blindNote(answer.blind)].filter(Boolean));
    const shown = clusters.filter((c) => !scope() || c.name === scope());
    clusterList.replaceChildren(...shown.map((c) => h('li', {},
      h('div', {}, h('strong', {}, c.name), h('span', {}, number(answer.perCluster[c.name] || 0, 'risk'))),
      state(...clusterStatus(c)),
      h('p', { class: 'muted small' }, c.coverage.containers ? `${c.coverage.scanned.toLocaleString('en')} of ${number(c.coverage.containers, 'container')} scanned for CVEs` : 'No containers reported'))),
    ...(shown.length ? [] : [h('li', { class: 'muted' }, 'No cluster has reported yet.')]));
    chart.show(answer.days);
  }

  return {
    element: h('div', { class: 'page' }, h('h1', {}, 'What needs you today'),
      h('section', { class: 'panel flowbox', 'aria-label': 'How events and CVEs come down to risks' }, flow),
      h('div', { class: 'columns uneven' },
        h('section', {}, h('h2', {}, 'Top risks'), risks),
        h('section', {}, h('h2', {}, 'Clusters'), clusterList)),
      chart.element),
    refresh,
  };
}

// drawFlow shows how much comes in and how little of it matters. The widths are
// not to scale.
function drawFlow(n, risks) {
  const gradient = svg('linearGradient', { id: 'flow', x1: 0, x2: 1000, y1: 0, y2: 0, gradientUnits: 'userSpaceOnUse' },
    svg('stop', { offset: 0 }), svg('stop', { offset: 0.5 }), svg('stop', { offset: 0.72, class: 'signal' }));
  const figure = (name, value, text) => h('div', { class: name }, h('strong', {}, value.toLocaleString('en')), h('span', {}, text));
  return [
    svg('svg', { viewBox: '0 0 1000 220', preserveAspectRatio: 'none', 'aria-hidden': 'true' }, svg('defs', {}, gradient),
      svg('path', { d: 'M0 6H220C290 6 280 26 350 26H500C580 26 570 58 640 58H740C800 58 790 108 850 108H870V112H850C780 112 795 62 740 62H640C570 62 580 94 500 94H350C280 94 290 106 220 106H0Z' }),
      svg('path', { d: 'M0 114H220C290 114 280 126 350 126H500C580 126 570 158 640 158H740C795 158 780 108 850 108H870V112H850C790 112 800 162 740 162H640C570 162 580 194 500 194H350C280 194 290 214 220 214H0Z' })),
    figure('events', n.events, 'Falco events, last 24 hours'),
    figure('alerts', n.alerts, n.alerts === 1 ? 'alert after the AI' : 'alerts after the AI'),
    figure('linked', n.activeAlerts, 'behind a current risk'),
    figure('cves', n.cves, n.cves === 1 ? 'CVE in your images' : 'CVEs in your images'),
    figure('programs', n.programCves, 'in running programs'),
    figure('used', n.riskCves, 'behind a risk'),
    figure('risks', risks, risks === 1 ? 'risk' : 'risks'),
  ];
}

const barHeight = 132;

function alertChart() {
  let chosen;
  const said = h('span', { class: 'said', 'aria-live': 'polite' });
  const bars = h('div', { class: 'panel bars' });
  const name = (date) => new Date(`${date}T12:00:00`).toLocaleDateString('en', { month: 'short', day: 'numeric' });
  const describe = (d) => `${name(d.date)}: ${d.held} held back, ${d.sent} for review`;

  function show(days) {
    if (!days.some((d) => d.date === chosen)) chosen = days.at(-1).date;
    const most = Math.max(1, ...days.map((d) => d.held + d.sent));
    const focused = bars.contains(document.activeElement) && document.activeElement.dataset.date;
    const choose = (d) => {
      chosen = d.date;
      said.textContent = describe(d);
      for (const bar of bars.children) bar.classList.toggle('chosen', bar.dataset.date === chosen);
    };
    bars.replaceChildren(...days.map((d) => {
      const part = (kind, count) => {
        const element = h('span', { class: kind });
        element.style.height = `${count && Math.max(3, Math.round((count / most) * barHeight))}px`;
        return element;
      };
      const pick = () => choose(d);
      return h('button', { 'data-date': d.date, 'aria-label': describe(d), onmouseenter: pick, onfocus: pick, onclick: pick },
        part('sent', d.sent), part('held', d.held), h('small', {}, String(Number(d.date.slice(-2)))));
    }));
    choose(days.find((d) => d.date === chosen));
    if (focused) bars.querySelector(`[data-date="${focused}"]`)?.focus();
  }

  return {
    element: h('section', {}, h('div', { class: 'legend' }, h('h2', {}, 'Alerts per day'),
      h('span', { class: 'key held' }, 'Held back by the AI'), h('span', { class: 'key sent' }, 'For review'), said), bars),
    show,
  };
}
