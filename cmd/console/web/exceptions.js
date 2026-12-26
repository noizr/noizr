import { action, ago, api, confirmDialog, h, notify, number, openDialog, state } from './dom.js';

const comparisons = { '=': 'is', startswith: 'starts with', endswith: 'ends with', contains: 'contains' };

// draftException lets the user build an exception from the fields of an alert and
// shows what it would have silenced
export function draftException(alert, suggestions) {
  const rules = Object.keys(suggestions);
  openDialog('Draft an exception', (close) => {
    let rule = rules[0];
    let conditions = [];
    let cluster = alert.cluster;
    let request = 0;
    let timer;
    const reason = h('input', { placeholder: 'Why is this harmless?', value: '' });
    const conditionList = h('div', { class: 'conditions' });
    const preview = h('div', {});
    const save = h('button', { class: 'primary', disabled: true }, 'Save draft');

    const exception = () => ({
      rule, cluster, alertId: alert.id, reason: reason.value,
      conditions: conditions.filter((c) => c.selected).map(({ field, op, value }) => ({ field, op, value })),
    });

    function update() {
      const current = ++request;
      save.disabled = true;
      clearTimeout(timer);
      timer = setTimeout(async () => {
        try {
          if (!conditions.some((c) => c.selected)) throw new Error('Select at least one field. Every selected field has to match.');
          const answer = await api('POST', '/exceptions/preview', exception());
          if (current !== request) return;
          preview.replaceChildren(impact(answer));
          save.disabled = false;
        } catch (error) {
          if (current === request) preview.replaceChildren(h('p', { class: 'callout warn' }, error.message));
        }
      }, 200);
    }

    function showConditions() {
      conditions = suggestions[rule].map((s) => ({ ...s }));
      conditionList.replaceChildren(...conditions.map((condition) => {
        const id = `field-${condition.field}`;
        const box = h('input', {
          type: 'checkbox', id, checked: condition.selected,
          onchange: () => { condition.selected = box.checked; update(); },
        });
        const changed = () => { condition.selected = true; box.checked = true; update(); };
        return h('div', { class: 'condition' }, box, h('label', { for: id, class: 'mono' }, condition.field),
          h('select', { 'aria-label': `Comparison for ${condition.field}`, onchange: (e) => { condition.op = e.target.value; changed(); } },
            Object.entries(comparisons).map(([op, name]) => h('option', { value: op }, name))),
          h('input', { class: 'mono', 'aria-label': `Value of ${condition.field}`, value: condition.value, oninput: (e) => { condition.value = e.target.value; changed(); } }),
          condition.problem && h('p', { class: 'problem' }, condition.problem));
      }));
      update();
    }

    const scope = (value, text) => h('label', { class: 'radio' }, h('input', {
      type: 'radio', name: 'scope', checked: cluster === value, onchange: () => { cluster = value; update(); },
    }), text);

    showConditions();
    return h('form', {
      onsubmit: action(async () => {
        await api('POST', '/exceptions', exception());
        close();
        notify('Draft saved. Approve it to roll it out.');
        location.hash = '#/rules';
      }),
    },
    h('div', {}, h('h2', {}, 'Draft an exception'),
      h('p', { class: 'muted' }, 'Falco stops reporting events of this rule that match all selected fields. Nothing changes until the draft is approved.')),
    h('label', { class: 'field' }, 'Rule', rules.length > 1
      ? h('select', { onchange: (e) => { rule = e.target.value; showConditions(); } }, rules.map((r) => h('option', { value: r }, r)))
      : h('span', {}, rule)),
    h('div', {}, h('h3', {}, 'Fields that have to match'), conditionList),
    h('div', { class: 'row' }, h('h3', {}, 'Applies to'), scope(alert.cluster, `Cluster ${alert.cluster}`), scope('', 'All clusters with this rule')),
    h('label', { class: 'field' }, 'Reason', reason),
    preview,
    h('footer', {}, h('button', { type: 'button', onclick: close }, 'Cancel'), save));
  });
}

function impact({ events, matched, threats, yaml }) {
  return h('div', { class: 'card' },
    h('p', {}, matched
      ? [`This would have silenced `, h('strong', {}, `${matched.toLocaleString('en')} of ${number(events, 'event')}`), ` of this rule in the alert history.`]
      : 'This matches none of the events in the alert history, so it may not do what you want.'),
    threats.length > 0 && h('div', { class: 'callout bad' },
      h('p', {}, h('strong', {}, `It would also have silenced events in ${number(threats.length, 'alert')} not marked as false:`)),
      h('ul', {}, threats.slice(0, 5).map((t) => h('li', {}, h('a', { href: `#/alerts/${t.id}`, target: '_blank' }, t.summary)))),
      h('p', {}, 'Select more fields to narrow it down.')),
    h('details', {}, h('summary', {}, 'Show the Falco rule'), h('pre', {}, yaml)));
}

export function rulesPage() {
  const noisy = h('section', {});
  const list = h('section', {});
  async function refresh() {
    const [{ rules }, { exceptions }, { clusters }] = await Promise.all(
      [api('GET', '/rules'), api('GET', '/exceptions'), api('GET', '/clusters')]);
    list.replaceChildren(...exceptionTable(exceptions, clusters, refresh));
    noisy.replaceChildren(...ruleTable(rules));
  }
  return { element: h('div', { class: 'page' }, list, noisy), refresh };
}

function ruleTable(rules) {
  return [
    h('div', {}, h('h1', {}, 'Rules that alerted'),
      h('p', { class: 'muted' }, 'A rule is noisy when at least 80% of its alerts were harmless.')),
    rules.length === 0 ? h('div', { class: 'card empty' }, h('p', {}, 'No rule has alerted yet.'))
      : h('div', { class: 'scroll' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, 'Rule'), h('th', {}, 'Cluster'), h('th', { class: 'number' }, 'Events'),
          h('th', { class: 'number' }, 'Alerts'), h('th', { class: 'number' }, 'Harmless'), h('th', {}, 'Last seen'), h('th', {}))),
        h('tbody', {}, rules.map((r) => h('tr', {},
          h('td', {}, r.rule, ' ', r.noisy && !r.tuned && h('span', { class: 'tag noisy' }, 'Noisy'), r.tuned && h('span', { class: 'tag' }, 'Has an exception')),
          h('td', {}, r.cluster), h('td', { class: 'number' }, r.events.toLocaleString('en')), h('td', { class: 'number' }, r.alerts.toLocaleString('en')),
          h('td', { class: 'number' }, `${Math.round((r.dismissed / r.alerts) * 100)}%`), h('td', {}, ago(r.lastSeen)),
          h('td', { class: 'actions' }, r.example && h('button', {
            onclick: action(async () => {
              const { alert, suggestions } = await api('GET', `/alerts/${r.example}`);
              draftException(alert, { [r.rule]: suggestions[r.rule] });
            }),
          }, 'Draft an exception'))))))),
  ];
}

function exceptionTable(exceptions, clusters, refresh) {
  const order = { draft: 0, active: 1, disabled: 2 };
  const sorted = [...exceptions].sort((a, b) => order[a.status] - order[b.status]);
  return [
    h('div', {}, h('h1', {}, 'Exceptions'),
      h('p', { class: 'muted' }, 'Approved exceptions are added to Falco in each cluster. If Falco stops starting with one, it is taken back by itself.')),
    sorted.length === 0
      ? h('div', { class: 'card empty' }, h('p', {}, 'No exceptions yet. Draft one from a noisy rule below, or from an alert you marked as a false positive.'))
      : h('div', { class: 'scroll' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, 'Rule and conditions'), h('th', {}, 'Applies to'), h('th', {}, 'State'), h('th', {}))),
        h('tbody', {}, sorted.map((e) => exceptionRow(e, clusters, refresh))))),
  ];
}

function exceptionRow(exception, clusters, refresh) {
  const post = (path, text) => async () => {
    await api('POST', `/exceptions/${exception.id}/${path}`);
    notify(text);
    await refresh();
  };
  return h('tr', {},
    h('td', {}, h('strong', {}, exception.rule),
      exception.conditions.map((c) => h('div', { class: 'mono' }, `${c.field} ${comparisons[c.op] || c.op} ${c.value}`)),
      h('div', { class: 'muted small' }, exception.reason && `${exception.reason} · `, `Drafted by ${exception.createdBy}, `, ago(exception.createdAt),
        exception.alertId && [' · ', h('a', { href: `#/alerts/${exception.alertId}` }, 'Alert')])),
    h('td', {}, exception.cluster || 'All clusters'),
    h('td', {}, exceptionState(exception, clusters)),
    h('td', { class: 'actions' },
      exception.status !== 'active' && h('button', {
        onclick: () => confirmDialog('Delete the exception?', `The exception for “${exception.rule}” is removed for good.`, 'Delete', async () => {
          await api('DELETE', `/exceptions/${exception.id}`);
          await refresh();
        }),
      }, 'Delete'),
      exception.status === 'active'
        ? h('button', { onclick: action(post('disable', 'Disabled. Falco will report these events again within a minute or two.')) }, 'Disable')
        : h('button', { class: 'primary', onclick: action(post('approve', 'Approved. The clusters pick it up within a minute.')) },
          exception.status === 'draft' ? 'Approve' : 'Approve again')));
}

function exceptionState(exception, clusters) {
  if (exception.status === 'draft') return state('wait', 'Waiting for approval');
  if (exception.status === 'disabled') return [state('', 'Disabled'), h('div', { class: 'muted small' }, `by ${exception.disabledBy}, `, ago(exception.disabledAt))];
  const relevant = clusters.filter((c) => !exception.cluster || c.name === exception.cluster);
  return [
    ...relevant.map((c) => h('div', {}, rollout(c, exception.id), relevant.length > 1 && ` · ${c.name}`)),
    h('div', { class: 'muted small' }, `Approved by ${exception.approvedBy}, `, ago(exception.approvedAt)),
  ];
}

// rollout describes how far an approved exception got in a cluster
function rollout(cluster, id) {
  if (cluster.blocked?.[id]) return h('span', { title: cluster.blocked[id] }, state('bad', 'Taken back, Falco failed'));
  if (!cluster.lastSync) return state('wait', 'No agent');
  if (!cluster.report?.operatorInstalled) return state('bad', 'Falco operator missing');
  if (!cluster.exceptions?.includes(id)) return state('', 'Rule not used there');
  const { tuning } = cluster.report;
  if (tuning.revision !== cluster.desired || tuning.state !== 'applied') return state('wait', 'Rolling out');
  return state('good', 'Active');
}
