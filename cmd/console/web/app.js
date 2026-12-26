import { alertsPage, resetAlerts } from './alerts.js';
import { clustersPage } from './clusters.js';
import { action, api, h, notify } from './dom.js';
import { rulesPage } from './exceptions.js';
import { resetRuntime, runtimePage } from './runtime.js';

const refreshEvery = 15000;
const app = document.getElementById('app');
const pages = { alerts: ['Alerts', alertsPage], runtime: ['Runtime', runtimePage], rules: ['Rules', rulesPage], clusters: ['Clusters', clustersPage] };

let user;
let content;
let current; // { name, element, refresh }

function brand() {
  return h('a', { class: 'brand', href: '#/alerts' }, h('img', { src: 'icon.svg', alt: '' }), h('span', {}, 'noizr'));
}

function showFrame() {
  content = h('main', {});
  app.replaceChildren(h('div', { class: 'frame' },
    h('header', { class: 'topbar' }, brand(),
      h('nav', { 'aria-label': 'Pages' }, Object.entries(pages).map(([name, [title]]) => h('a', { href: `#/${name}`, 'data-page': name }, title))),
      h('div', { class: 'who' }, h('span', { class: 'muted' }, user), h('button', {
        onclick: action(async () => { await api('POST', '/logout'); showLogin(); }),
      }, 'Sign out'))),
    content));
}

function route() {
  if (!user) return;
  const [, name, id] = location.hash.split('/');
  if (!pages[name]) {
    location.replace('#/alerts');
    return;
  }
  const [title, build] = pages[name];
  document.title = `${title} · noizr`;
  for (const link of app.querySelectorAll('nav a')) {
    if (link.dataset.page === name) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  const next = build(id && decodeURIComponent(id));
  const changed = next.element !== current?.element;
  current = next;
  if (changed) {
    content.replaceChildren(next.element);
    content.scrollTop = 0;
    next.refresh().catch((error) => notify(error.message));
  }
}

function showLogin() {
  user = undefined;
  current = undefined;
  resetAlerts();
  resetRuntime();
  document.querySelectorAll('dialog').forEach((d) => d.close());
  document.title = 'Sign in · noizr';
  const name = h('input', { autocomplete: 'username', required: true, value: 'admin' });
  const password = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  app.replaceChildren(h('div', { class: 'login' }, h('form', {
    onsubmit: action(async () => {
      ({ user } = await api('POST', '/login', { user: name.value, password: password.value }));
      start();
    }),
  }, brand(), h('label', { class: 'field' }, 'User name', name), h('label', { class: 'field' }, 'Password', password),
  h('button', { class: 'primary' }, 'Sign in'))));
  password.focus();
}

function start() {
  showFrame();
  route();
}

window.addEventListener('hashchange', route);
window.addEventListener('signedout', () => { if (user) showLogin(); });
setInterval(() => {
  // Not under an open dialog or menu, or in a tab nobody looks at
  const busy = document.querySelector('dialog') || document.activeElement?.tagName === 'SELECT';
  if (user && current && !document.hidden && !busy) current.refresh().catch(() => {});
}, refreshEvery);

try {
  ({ user } = await api('GET', '/me'));
  start();
} catch {
  showLogin();
}
