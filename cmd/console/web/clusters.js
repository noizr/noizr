import { action, ago, api, confirmDialog, h, number, openDialog, state } from './dom.js';

const staleAfter = 5 * 60 * 1000;

export function clustersPage() {
  const list = h('div', { class: 'page' });
  async function refresh() {
    const { clusters } = await api('GET', '/clusters');
    // Keep the sections open that the user opened
    const open = new Set([...list.querySelectorAll('details[open]')].map((d) => d.id));
    list.replaceChildren(
      h('div', { class: 'heading' },
        h('div', {}, h('h1', {}, 'Clusters'), h('p', { class: 'muted' }, 'Falco as each cluster’s agent sees it.')),
        h('button', { class: 'primary', onclick: () => addCluster(refresh) }, 'Add a cluster')),
      ...clusters.map((c) => card(c, refresh)),
      ...(clusters.length ? [] : [h('div', { class: 'card empty' }, h('p', {}, 'No cluster has reported yet. This one appears once its agent or Falco has connected.'))]));
    for (const id of open) document.getElementById(id)?.setAttribute('open', '');
  }
  return { element: list, refresh };
}

// clusterStatus says how Falco is doing in a cluster
export function clusterStatus({ report, lastSync }) {
  const down = (report?.nodes || []).filter((n) => !n.ready);
  if (!lastSync) return ['wait', 'No agent has connected'];
  if (Date.now() - new Date(lastSync) >= staleAfter) return ['bad', 'The agent is not reporting'];
  if (down.length) return ['bad', `Falco is down on ${number(down.length, 'node')}`];
  if (!report?.nodes.length) return ['wait', 'Falco is not installed'];
  return ['good', `Falco is running on ${number(report.nodes.length, 'node')}`];
}

function card(cluster, refresh) {
  const { report, coverage } = cluster;
  const down = (report?.nodes || []).filter((n) => !n.ready);
  const versions = [...new Set((report?.nodes || []).map((n) => n.version).filter(Boolean))].sort();
  const artifacts = (report?.artifacts || []).filter((a) => a.installed !== 'True');
  const id = (part) => `${part}-${cluster.name}`;

  return h('section', { class: 'card' },
    h('div', { class: 'heading' }, h('div', { class: 'row' }, h('h2', {}, cluster.name), state(...clusterStatus(cluster))),
      cluster.removable && h('button', {
        onclick: () => confirmDialog(`Remove ${cluster.name}?`, 'Its token stops working at once, so its alerts are refused. Alerts it already sent stay in the history, and its Falco keeps the exceptions it has.', 'Remove', async () => {
          await api('DELETE', `/clusters/${cluster.name}`);
          await refresh();
        }),
      }, 'Remove')),
    h('dl', { class: 'facts' }, [
      ['Falco version', versions.join(', ') || 'unknown'],
      ['Managed by', report && (report.operatorInstalled ? 'Falco operator' : 'Other means')],
      ['Exceptions', report && tuningText(cluster)],
      ['Containers', coverage.containers > 0 && `${coverage.containers.toLocaleString('en')}, ${coverage.scanned.toLocaleString('en')} scanned for CVEs`],
      ['Processes', coverage.nodes > 0 && (coverage.processNodes ? `From ${coverage.processNodes} of ${number(coverage.nodes, 'node')}` : 'Only from alerts')],
      ['Last alert', ago(cluster.lastEvent)],
      ['Last agent report', ago(cluster.lastSync)],
    ].filter(([, value]) => value).map(([key, value]) => h('div', {}, h('dt', {}, key), h('dd', {}, value)))),
    versions.length > 1 && h('p', { class: 'callout warn' }, 'The nodes run different Falco versions.'),
    report && !report.operatorInstalled && h('p', { class: 'callout' }, 'Rule exceptions need the ',
      h('a', { href: 'https://falco.org/docs/setup/operator/', target: '_blank', rel: 'noreferrer' }, 'Falco operator'),
      '. Without it, this page shows only the Falco pods.'),
    coverage.containers > 0 && !coverage.scannerInstalled && h('p', { class: 'callout' }, 'To see the CVEs of the images, install ',
      h('a', { href: 'https://github.com/aquasecurity/trivy-operator', target: '_blank', rel: 'noreferrer' }, 'Trivy Operator'), '.'),
    [...(report?.problems || []), ...(coverage.problems || [])].map((p) => h('p', { class: 'callout warn' }, p)),
    (report?.instances || []).filter((i) => i.message).map((i) => h('p', { class: 'callout warn' }, `${i.namespace}/${i.name}: ${i.message}`)),
    report?.tuning.state === 'error' && h('p', { class: 'callout bad' }, report.tuning.message),
    report?.nodes.length > 0 && h('details', { id: id('nodes'), open: down.length > 0 }, h('summary', {}, number(report.nodes.length, 'node')),
      h('div', { class: 'scroll' }, h('table', {},
        h('thead', {}, h('tr', {}, ['Node', 'State', 'Falco', 'Restarts', 'Pod'].map((t) => h('th', {}, t)))),
        h('tbody', {}, report.nodes.map((n) => h('tr', {}, h('td', {}, n.name),
          h('td', {}, n.ready ? state('good', 'Running') : state('bad', n.message || 'Not ready')), h('td', {}, n.version),
          h('td', {}, String(n.restarts)), h('td', { class: 'mono' }, `${n.namespace}/${n.pod}`))))))),
    report?.artifacts.length > 0 && h('details', { id: id('artifacts'), open: artifacts.length > 0 },
      h('summary', {}, number(report.artifacts.length, 'rules file, plugin or setting', 'rules files, plugins and settings')),
      h('div', { class: 'scroll' }, h('table', {},
        h('thead', {}, h('tr', {}, ['Name', 'Kind', 'Source', 'State'].map((t) => h('th', {}, t)))),
        h('tbody', {}, report.artifacts.map((a) => h('tr', {}, h('td', {}, a.name, ' ', a.managed && h('span', { class: 'tag' }, 'noizr')),
          h('td', {}, a.kind), h('td', { class: 'mono' }, a.source),
          h('td', {}, artifactState(a), a.message && h('div', { class: 'muted small' }, a.message)))))))));
}

function artifactState(artifact) {
  if (artifact.installed === 'True') return state('good', 'Installed');
  return artifact.installed === 'False' ? state('bad', 'Not installed') : state('wait', 'Pending');
}

function tuningText({ report, desired, exceptions = [], blocked }) {
  const count = exceptions.length;
  const taken = Object.keys(blocked || {}).length;
  const settled = report.tuning.revision === desired && (report.tuning.state === 'applied' || !desired);
  return [
    count === 0 ? 'None' : `${count} ${settled ? 'active' : 'rolling out'}`,
    taken > 0 && [', ', h('a', { href: '#/rules' }, `${taken} taken back`)],
  ];
}

function addCluster(refresh) {
  openDialog('Add a cluster', (close) => {
    const name = h('input', { required: true, pattern: '[a-z0-9]([a-z0-9\\-]{0,61}[a-z0-9])?', placeholder: 'production-eu', autocomplete: 'off', autofocus: true });
    const form = h('form', {
      onsubmit: action(async () => {
        const added = await api('POST', '/clusters', { name: name.value });
        form.replaceWith(instructions(added, close));
        await refresh();
      }),
    },
    h('div', {}, h('h2', {}, 'Add a cluster'), h('p', { class: 'muted' }, 'You get a token that its Falco and agent use to connect to noizr.')),
    h('label', { class: 'field' }, 'Name', name, h('span', { class: 'muted small' }, 'Lower-case letters, digits and dashes')),
    h('footer', {}, h('button', { type: 'button', onclick: close }, 'Cancel'), h('button', { class: 'primary' }, 'Add')));
    return form;
  });
}

function instructions({ name, token }, close) {
  const command = `helm repo add falcosecurity https://falcosecurity.github.io/charts
helm upgrade --install falco-operator falcosecurity/falco-operator \\
  --namespace falco-operator --create-namespace --wait

helm repo add aqua https://aquasecurity.github.io/helm-charts/
helm upgrade --install trivy-operator aqua/trivy-operator \\
  --namespace trivy-system --create-namespace \\
  --set trivy.additionalVulnerabilityReportFields="Target\\,Class\\,PackagePath"

helm upgrade --install noizr-agent ./deployments/helm-agent \\
  --namespace falco --create-namespace \\
  --set server.url=https://<address of the noizr receiver> \\
  --set cluster=${name} \\
  --set token=${token} \\
  --set processes.enabled=true \\
  --set falco.create=true`;
  const copy = h('button', {
    type: 'button',
    onclick: async () => {
      try {
        await navigator.clipboard.writeText(command);
        copy.textContent = 'Copied';
      } catch { // not available without HTTPS
        getSelection().selectAllChildren(text);
        copy.textContent = 'Selected';
      }
    },
  }, 'Copy');
  const text = h('pre', {}, command);
  return h('form', { onsubmit: (event) => { event.preventDefault(); close(); } },
    h('div', {}, h('h2', {}, `Connect ${name}`),
      h('p', {}, 'Run this in the new cluster, from a copy of the noizr repository. It installs Falco, Trivy Operator and the noizr agent. Leave out ', h('code', {}, 'falco.create'),
        ' if Falco is already there, and ', h('code', {}, 'processes.enabled'), ' if noizr should not see all processes: it runs with extra rights on every node for that.')),
    text,
    h('p', { class: 'callout warn' }, 'Copy it now. The token is not shown again. Use an https address, because the token is sent with every request.'),
    h('footer', {}, copy, h('button', { class: 'primary' }, 'Done')));
}
