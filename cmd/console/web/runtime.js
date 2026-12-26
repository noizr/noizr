import { ago, api, h, notify, number, state } from './dom.js';
import { counts, endOfLife, fixable, vulnerabilityTable } from './vulnerabilities.js';

const filter = { cluster: '', show: '', q: '' };
const shows = {
  '': 'Everything', both: 'Alerts and critical CVEs', alerts: 'With open alerts', vulnerable: 'With critical CVEs', machines: 'Machines',
};
const firstVulnerabilities = 20;
const firstProcesses = 30;

// targetLink leads to a container or machine
export function targetLink(cluster, key) {
  return `#/runtime/${encodeURIComponent(JSON.stringify([cluster, key]))}`;
}

// The page keeps the list while another container is opened
let page;

export function runtimePage(id) {
  if (!page) page = createPage();
  page.open(id);
  return { element: page.element, refresh: page.refresh };
}

export function resetRuntime() {
  page = undefined;
}

function createPage() {
  let selected;
  let request = 0;
  const items = h('ul', { class: 'items' });
  const detail = h('div', { class: 'detail' });
  const coverage = h('p', { class: 'muted small' });
  const clusterSelect = h('select', { 'aria-label': 'Cluster', onchange: (e) => { filter.cluster = e.target.value; reload(); } },
    h('option', { value: '' }, 'All clusters'));
  let typing;
  const element = h('div', { class: 'alerts' },
    h('div', { class: 'list' },
      h('div', { class: 'filters' },
        h('input', {
          type: 'search', placeholder: 'Search container, process, CVE…', 'aria-label': 'Search', value: filter.q, oninput: (event) => {
            clearTimeout(typing);
            const { value } = event.target;
            typing = setTimeout(() => { filter.q = value; reload(); }, 250);
          },
        }),
        h('div', { class: 'row' },
          h('select', { 'aria-label': 'Show', onchange: (e) => { filter.show = e.target.value; reload(); } },
            Object.entries(shows).map(([value, text]) => h('option', { value }, text))),
          clusterSelect),
        coverage),
      items),
    detail);

  function reload() {
    refresh().catch((error) => notify(error.message));
  }

  async function refresh() {
    const current = ++request;
    const answer = await api('GET', `/targets?${new URLSearchParams(filter)}`);
    if (current !== request) return;

    coverage.textContent = answer.containers
      ? `${number(answer.containers, 'container')}, ${answer.scanned === answer.containers ? 'all scanned for CVEs' : `${answer.scanned.toLocaleString('en')} scanned for CVEs`}`
      : '';
    const options = [h('option', { value: '' }, 'All clusters'), ...answer.clusters.map((c) => h('option', { value: c }, c))];
    if (options.length !== clusterSelect.options.length) {
      clusterSelect.replaceChildren(...options);
      clusterSelect.value = filter.cluster;
    }

    const focused = items.contains(document.activeElement) && document.activeElement.getAttribute('href');
    const filtered = filter.q || filter.cluster || filter.show;
    items.replaceChildren(...answer.targets.map(item),
      ...(answer.targets.length ? [] : [h('li', { class: 'empty' }, h('p', {}, filtered
        ? 'Nothing that runs matches these filters.'
        : 'No containers yet. They appear about a minute after the agent of a cluster has connected.'))]),
      ...(answer.total > answer.targets.length ? [h('li', { class: 'more muted' }, `Showing the ${answer.targets.length} most urgent of ${answer.total.toLocaleString('en')}. Search to find others.`)] : []));
    if (focused) items.querySelector(`a[href="${CSS.escape(focused)}"]`)?.focus();
  }

  function item(target) {
    const href = targetLink(target.cluster, target.key);
    return h('li', {}, h('a', { href, 'data-severity': target.severity, 'aria-current': href === selected && 'true' },
      h('span', { class: 'title' }, target.name),
      h('span', { class: 'meta' }, h('span', {}, [target.cluster, place(target)].filter(Boolean).join(' · ')), h('span', {})),
      h('span', { class: 'meta wrap' },
        target.openAlerts > 0 && h('span', { class: 'severity' }, number(target.openAlerts, 'open alert')),
        target.scan ? counts(target.scan.counts, false) : target.kind === 'container' && h('span', {}, 'Not scanned'),
        target.processes !== null && h('span', {}, number(target.processes, 'process', 'processes')))));
  }

  async function open(id) {
    selected = id && `#/runtime/${encodeURIComponent(id)}`;
    element.classList.toggle('open', Boolean(id));
    for (const link of items.querySelectorAll('a')) {
      if (link.getAttribute('href') === selected) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    }
    if (!id) {
      detail.replaceChildren(h('div', { class: 'empty' }, h('p', {}, 'Select a container or machine to see its processes, alerts and CVEs.')));
      return;
    }
    const mine = selected;
    try {
      const [cluster, key] = JSON.parse(id);
      const answer = await api('GET', `/target?${new URLSearchParams({ cluster, key })}`);
      if (selected !== mine) return;
      detail.replaceChildren(h('a', { class: 'back', href: '#/runtime' }, 'Back to the list'), article(answer));
      detail.scrollTop = 0;
    } catch (error) {
      if (selected === mine) detail.replaceChildren(h('div', { class: 'empty' }, h('p', {}, error instanceof SyntaxError ? 'This link is not valid.' : error.message)));
    }
  }

  open();
  return { element, refresh, open };
}

function place(target) {
  if (target.kind === 'machine') return 'Machine';
  return `${target.namespace}/${target.ownerName}`;
}

function article({ target, containers, images, processes, alerts, alertCount }) {
  const machine = target.kind === 'machine';
  return h('article', {},
    h('header', {}, h('h1', {}, target.name),
      h('p', { class: 'muted' }, machine ? `Machine in cluster ${target.cluster}. Processes in containers are listed with their container.`
        : `${target.ownerKind} ${target.ownerName} in ${target.cluster} · ${target.namespace}`)),
    h('dl', { class: 'facts' }, [
      ['Image', target.images.join(', ')],
      ['Running', !machine && number(target.replicas, 'container')],
      [target.nodes.length > 1 ? 'Machines' : 'Machine', !machine && target.nodes.join(', ')],
      ['Open alerts', String(target.openAlerts)],
      ['Last alert', alertCount > 0 && ago(target.lastAlert)],
    ].filter(([, value]) => value).map(([key, value]) => h('div', {}, h('dt', {}, key), h('dd', {}, value)))),
    alertSection(alerts, alertCount),
    processSection(target, processes),
    machine ? h('section', {}, h('h2', {}, 'CVEs'), h('p', { class: 'muted' }, 'Trivy Operator scans container images, so there are no CVEs for programs on the machine itself.'))
      : imageSections(images, processes),
    containers.length > 0 && h('section', {}, h('h2', {}, 'Pods'),
      h('ul', { class: 'plainlist mono' }, containers.map((c) => h('li', {}, c.pod, h('span', { class: 'muted' }, ` on ${c.node}`))))));
}

function alertSection(alerts, total) {
  return h('section', {}, h('h2', {}, 'Alerts'),
    total === 0 ? h('p', { class: 'muted' }, 'Falco has reported nothing here.')
      : h('ul', { class: 'plainlist' }, alerts.map((a) => {
        const sent = a.outcome === 'threat' || a.outcome === 'unanalyzed';
        return h('li', { 'data-severity': sent && a.severity }, h('span', { class: 'severity' }, sent ? a.severity : 'Held back'), ' ',
          h('a', { href: `#/alerts/${a.id}` }, a.summary), h('span', { class: 'muted small' }, ' ', ago(a.lastSeen), a.status !== 'open' && ', reviewed'));
      })),
    total > alerts.length && h('p', { class: 'muted small' }, `The latest ${alerts.length} of ${total}.`));
}

function processSection(target, processes) {
  const body = h('tbody', {}, processes.slice(0, firstProcesses).map(processRow));
  return h('section', {}, h('h2', {}, 'Processes'),
    target.processes === null && h('p', { class: 'callout' }, processes.length ? 'Only processes from alerts are known here. ' : 'The running processes are not known. ',
      'To see all of them, set ', h('code', {}, 'processes.enabled'), ' for the agent of this cluster.'),
    target.processes !== null && processes.length === 0 && h('p', { class: 'muted' }, 'None.'),
    processes.length > 0 && h('div', { class: 'scroll' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Program', 'Command', 'User', 'CVEs in the program', 'State'].map((t) => h('th', {}, t)))), body)),
    more(processes, firstProcesses, body, processRow));
}

function processRow(p) {
  const known = Object.values(p.counts).some((n) => n > 0);
  return h('tr', {},
    h('td', {}, p.name, p.count > 1 && p.running && h('span', { class: 'muted' }, ` ×${p.count.toLocaleString('en')}`), h('div', { class: 'muted small mono' }, p.exe)),
    h('td', { class: 'mono command' }, p.cmdline),
    h('td', {}, p.user || (p.uid === 0 ? 'root' : String(p.uid))),
    h('td', {}, known && counts(p.counts)),
    h('td', {}, p.running ? state('good', 'Running') : state('', 'Not running now'),
      p.deleted && h('div', {}, state('wait', 'File deleted or replaced')),
      p.alerts.length > 0 && h('div', {}, h('a', { href: `#/alerts/${p.alerts[0]}` }, number(p.alerts.length, 'alert')))));
}

function imageSections(images, processes) {
  if (images.length === 0) {
    return h('section', {}, h('h2', {}, 'CVEs'), h('p', { class: 'callout' }, 'This image has not been scanned. Scans come from ',
      h('a', { href: 'https://github.com/aquasecurity/trivy-operator', target: '_blank', rel: 'noreferrer' }, 'Trivy Operator'),
      '. If it is installed, a new image takes a few minutes.'));
  }
  return images.map((image) => {
    // Those in programs that run or alerted come first
    const sorted = [...image.vulnerabilities].sort((a, b) => Boolean(b.usedBy) - Boolean(a.usedBy));
    const inUse = sorted.filter((v) => v.usedBy).length;
    const holder = h('div', {}, vulnerabilityTable(sorted.slice(0, firstVulnerabilities)));
    return h('section', {},
      h('h2', {}, images.length > 1 ? `CVEs in ${image.image}` : 'CVEs'),
      h('p', {}, counts(image.counts), ' ', h('span', { class: 'muted' }, fixable(image), ' Scanned ', ago(image.scannedAt), '.')),
      endOfLife(image),
      inUse > 0 ? h('p', {}, `${number(inUse, 'is', 'are')} in programs that run or alerted. They are listed first.`)
        : sorted.length > 0 && processes.length > 0 && h('p', { class: 'muted' }, 'None was found in the programs above. The libraries they load can still have some.'),
      sorted.length > 0 && holder,
      sorted.length > firstVulnerabilities && h('button', {
        class: 'plain', onclick: (e) => { holder.replaceChildren(vulnerabilityTable(sorted)); e.target.remove(); },
      }, `Show all ${sorted.length.toLocaleString('en')}`));
  });
}

function more(list, first, body, row) {
  return list.length > first && h('button', {
    class: 'plain', onclick: (e) => { body.append(...list.slice(first).map(row)); e.target.remove(); },
  }, `Show all ${list.length.toLocaleString('en')}`);
}
