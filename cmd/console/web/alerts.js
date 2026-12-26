import { action, ago, api, h, notify, number, state } from './dom.js';
import { draftException } from './exceptions.js';
import { targetLink } from './runtime.js';
import { counts, endOfLife, fixable, vulnerabilityTable } from './vulnerabilities.js';

const pageSize = 50;
const tabs = { review: 'To review', dismissed: 'Held back', reviewed: 'Reviewed', all: 'All' };
const severities = ['Critical', 'High', 'Medium', 'Low'];
const statuses = {
  open: ['wait', 'Not reviewed'],
  confirmed: ['bad', 'Confirmed threat'],
  false_positive: ['', 'False positive'],
  resolved: ['good', 'Resolved'],
};
const filter = { view: 'review', cluster: '', severity: '', q: '' };
const emptyText = {
  review: 'Nothing to review. Alerts the AI takes for a threat show up here.',
  dismissed: 'The AI has not held back any alerts. Those it takes for harmless, or is not sure about, are listed here instead of being sent out.',
  reviewed: 'No alert has been reviewed yet.',
  all: 'No alerts yet. They appear about a minute after Falco reports something.',
};

// The page keeps the list while another alert is opened
let page;

export function alertsPage(id) {
  if (!page) page = createPage();
  page.open(id);
  return { element: page.element, refresh: page.refresh };
}

export function resetAlerts() {
  page = undefined;
}

function createPage() {
  let selected;
  let shown = pageSize;
  let request = 0;
  const tabRow = h('div', { class: 'tabs' });
  const items = h('ul', { class: 'items' });
  const detail = h('div', { class: 'detail' });

  const clusterSelect = h('select', { 'aria-label': 'Cluster', onchange: change('cluster') }, h('option', { value: '' }, 'All clusters'));
  const severitySelect = h('select', { 'aria-label': 'Severity', onchange: change('severity') },
    h('option', { value: '' }, 'All severities'), severities.map((s) => h('option', { value: s }, s)));
  let typing;
  const search = h('input', {
    type: 'search', placeholder: 'Search rule, pod, image…', 'aria-label': 'Search', oninput: (event) => {
      clearTimeout(typing);
      const { value } = event.target;
      typing = setTimeout(() => { filter.q = value; reload(); }, 250);
    },
  });
  const element = h('div', { class: 'alerts' },
    h('div', { class: 'list' },
      h('div', { class: 'filters' }, tabRow, search, h('div', { class: 'row' }, clusterSelect, severitySelect)), items),
    detail);

  function change(name) {
    return (event) => { filter[name] = event.target.value; reload(); };
  }

  function reload() {
    shown = pageSize;
    refresh().catch((error) => notify(error.message));
  }

  async function refresh() {
    const current = ++request;
    const alerts = [];
    let answer;
    do { // the server limits how many it returns at once
      answer = await api('GET', `/alerts?${new URLSearchParams({ ...filter, offset: alerts.length, limit: 200 })}`);
      alerts.push(...answer.alerts);
    } while (answer.alerts.length && alerts.length < Math.min(shown, answer.total));
    if (current !== request) return;

    tabRow.replaceChildren(...Object.entries(tabs).map(([view, name]) => h('button', {
      'aria-pressed': String(filter.view === view), onclick: () => { filter.view = view; reload(); },
    }, name, h('span', { class: 'count' }, (answer.counts[view] || 0).toLocaleString('en')))));

    const options = [h('option', { value: '' }, 'All clusters'), ...answer.clusters.map((c) => h('option', { value: c }, c || '(none)'))];
    if (options.length !== clusterSelect.options.length) {
      clusterSelect.replaceChildren(...options);
      clusterSelect.value = filter.cluster;
    }

    const focused = items.contains(document.activeElement) && document.activeElement.getAttribute('href');
    const filtered = filter.q || filter.cluster || filter.severity;
    items.replaceChildren(...alerts.slice(0, shown).map(item),
      ...(alerts.length ? [] : [h('li', { class: 'empty' }, h('p', {}, filtered ? 'No alert matches these filters.' : emptyText[filter.view]))]),
      ...(answer.total > shown ? [h('li', { class: 'more' }, h('button', {
        onclick: action(async () => { shown += pageSize; await refresh(); }),
      }, 'Show more'))] : []));
    if (focused) items.querySelector(`a[href="${CSS.escape(focused)}"]`)?.focus();
  }

  function item(alert) {
    const sent = alert.outcome === 'threat' || alert.outcome === 'unanalyzed';
    return h('li', {}, h('a', {
      href: `#/alerts/${alert.id}`, 'data-severity': sent && alert.severity, class: !sent && 'held',
      'aria-current': alert.id === selected && 'true',
    },
    h('span', { class: 'title' }, alert.summary),
    h('span', { class: 'meta' },
      h('span', { class: 'severity' }, verdictLabel(alert)),
      h('span', {}, place(alert)),
      alert.vulnerabilities?.counts.critical > 0 && h('span', { class: 'tag' }, number(alert.vulnerabilities.counts.critical, 'critical CVE')),
      alert.eventCount > 1 && h('span', {}, `×${alert.eventCount.toLocaleString('en')}`),
      ago(alert.lastSeen))));
  }

  async function open(id) {
    selected = id;
    element.classList.toggle('open', Boolean(id));
    for (const link of items.querySelectorAll('a')) {
      if (link.getAttribute('href') === `#/alerts/${id}`) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    }
    if (!id) {
      detail.replaceChildren(h('div', { class: 'empty' }, h('p', {}, 'Select an alert to see what happened.')));
      return;
    }
    try {
      const answer = await api('GET', `/alerts/${encodeURIComponent(id)}`);
      if (selected !== id) return;
      detail.replaceChildren(h('a', { class: 'back', href: '#/alerts' }, 'Back to the list'), article(answer));
      detail.scrollTop = 0;
    } catch (error) {
      if (selected === id) detail.replaceChildren(h('div', { class: 'empty' }, h('p', {}, error.message)));
    }
  }

  function article({ alert, suggestions, processes, running }) {
    const setStatus = (status, text) => action(async () => {
      await api('POST', `/alerts/${alert.id}/status`, { status });
      notify(text);
      await Promise.all([open(alert.id), refresh()]);
    });
    const draft = h('button', {
      class: alert.status === 'false_positive' && 'primary',
      onclick: () => draftException(alert, suggestions),
    }, 'Draft an exception');
    const [kind, name] = statuses[alert.status] || ['', alert.status];
    const button = (status, label, text) => alert.status !== status && h('button', { onclick: setStatus(status, text) }, label);

    return h('article', { 'data-severity': alert.severity },
      h('header', {},
        h('div', { class: 'row small' }, h('span', { class: 'severity' }, verdictLabel(alert)),
          alert.outcome !== 'unanalyzed' && h('span', { class: 'muted' }, `${Math.round(alert.confidenceScore * 100)}% sure`),
          h('span', { class: 'muted' }, state(kind, name), alert.statusBy && [` by ${alert.statusBy}, `, ago(alert.statusAt)])),
        h('h1', {}, alert.summary)),
      h('div', { class: 'row' },
        button('confirmed', 'Confirm threat', 'Marked as a confirmed threat.'),
        button('false_positive', 'False positive', 'Marked as a false positive. You can now draft an exception for the rule.'),
        button('resolved', 'Resolve', 'Resolved. If it happens again, it will be analyzed anew.'),
        alert.status !== 'open' && button('open', 'Reopen', 'Reopened.'),
        draft),
      outcomeNote(alert),
      alert.reasoning && h('section', {}, h('h2', {}, alert.outcome === 'benign' ? 'Why the AI thinks it is harmless' : 'Why the AI thinks so'), h('p', { class: 'prose' }, alert.reasoning)),
      alert.recommendation && h('section', {}, h('h2', {}, 'What to do'), h('p', { class: 'prose' }, alert.recommendation)),
      h('dl', { class: 'facts' }, [
        ['Cluster', alert.cluster], [alert.nodes?.length > 1 ? 'Nodes' : 'Node', alert.nodes?.join(', ')], ['Namespace', alert.namespace],
        ['Pod', alert.pod], ['Container', alert.container && alert.container !== 'host' && running
          ? h('a', { href: targetLink(alert.cluster, alert.target) }, alert.container) : alert.container], ['Image', alert.image],
        ['First seen', ago(alert.createdAt)], ['Last seen', ago(alert.lastSeen)],
      ].filter(([, value]) => value && value !== 'host').map(([key, value]) => h('div', {}, h('dt', {}, key), h('dd', {}, value)))),
      processList(processes),
      findingsSection(alert, running),
      h('section', {},
        h('h2', {}, `Falco reported ${number(alert.eventCount, 'event')}`),
        alert.originalEvents.length < alert.eventCount && h('p', { class: 'muted small' }, 'Repeats of the same event are shown once.'),
        alert.originalEvents.map(eventDetails)));
  }

  open();
  return { element, refresh, open };
}

// processList shows who did it: the program, what started it and what it touched
function processList(processes) {
  return processes.length > 0 && h('section', {}, h('h2', {}, processes.length > 1 ? 'Processes' : 'Process'),
    processes.map((p) => h('div', { class: 'process' },
      h('div', {}, (p.parents || []).toReversed().map((parent) => [h('span', { class: 'muted' }, parent), h('span', { class: 'muted', 'aria-label': 'started' }, ' › ')]),
        h('strong', {}, p.name), p.user && h('span', { class: 'muted' }, ` as ${p.user}`)),
      h('div', { class: 'mono' }, p.cmdline || p.exe),
      p.files && h('div', { class: 'muted small mono' }, p.files.join(', ')))));
}

function findingsSection(alert, running) {
  const found = alert.vulnerabilities;
  if (!found) {
    return alert.container && alert.container !== 'host' && h('section', {}, h('h2', {}, 'CVEs in the image'),
      h('p', { class: 'muted' }, 'There is no scan of this image.'));
  }
  return h('section', {}, h('h2', {}, 'CVEs in the image'),
    h('p', {}, counts(found.counts), ' ', h('span', { class: 'muted' }, fixable(found), ' Scanned ', ago(found.scannedAt), '.')),
    endOfLife(found),
    found.involved.length > 0
      ? [h('h3', {}, 'In the programs of this alert'), vulnerabilityTable(found.involved)]
      : found.others.length > 0 && h('p', { class: 'muted' }, 'None was found in the programs of this alert. The libraries they load can still have some.'),
    found.others.length > 0 && h('details', {}, h('summary', {}, 'Most urgent in the rest of the image'), vulnerabilityTable(found.others)),
    running && h('p', {}, h('a', { href: targetLink(alert.cluster, alert.target) }, 'Everything about this container')));
}

function verdictLabel(alert) {
  switch (alert.outcome) {
    case 'benign': return 'Harmless';
    case 'low_confidence': return `Unsure, ${alert.severity.toLowerCase()}`;
    default: return alert.severity;
  }
}

function outcomeNote(alert) {
  switch (alert.outcome) {
    case 'low_confidence':
      return h('p', { class: 'callout' }, 'The AI suspects a threat, but is less sure than the set minimum. The alert was not sent to your webhook.');
    case 'unanalyzed':
      return h('p', { class: 'callout warn' }, 'The AI gave no usable answer, so the severity comes from Falco. Please judge the events yourself.');
    default:
      return undefined;
  }
}

function place(alert) {
  const where = alert.pod ? `${alert.namespace}/${alert.pod}` : (alert.container && alert.container !== 'host' && alert.container) || alert.nodes?.[0] || alert.workload;
  return [alert.cluster, where].filter(Boolean).join(' · ');
}

function eventDetails(event) {
  const fields = Object.entries(event.output_fields || {}).filter(([, value]) => value !== null && value !== '').sort(([a], [b]) => a.localeCompare(b));
  return h('details', { class: 'event' },
    h('summary', {}, h('h3', {}, event.rule),
      h('span', { class: 'muted small' }, event.count > 1 && `×${event.count.toLocaleString('en')} · `, event.priority),
      h('span', { class: 'output mono' }, event.output)),
    h('dl', { class: 'fields mono' },
      [['time', event.time], ['hostname', event.hostname], ['tags', event.tags?.join(', ')], ...fields]
        .filter(([, value]) => value).map(([key, value]) => [h('dt', {}, key), h('dd', {}, String(value))])));
}
