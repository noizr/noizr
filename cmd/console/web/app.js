import { alertsPage, resetAlerts } from './alerts.js';
import { clustersPage } from './clusters.js';
import { action, api, h, notify } from './dom.js';
import { rulesPage } from './exceptions.js';
import { icon } from './icons.js';
import { overviewPage } from './overview.js';
import { mapPage, risksPage } from './risks.js';
import { resetRuntime, runtimePage } from './runtime.js';
import { resetScope, scopeControl } from './scope.js';

const refreshEvery = 15000;
const app = document.getElementById('app');
// Scoped pages follow the choice of a cluster
const pages = {
  overview: { title: 'Overview', icon: 'overview', build: overviewPage, scoped: true },
  risks: { title: 'Risks', icon: 'risks', build: risksPage, scoped: true },
  map: { title: 'Map', icon: 'map', build: mapPage, scoped: true },
  alerts: { title: 'Alerts', icon: 'alert', build: alertsPage, scoped: true },
  runtime: { title: 'Runtime', icon: 'runtime', build: runtimePage, scoped: true },
  rules: { title: 'Rules', icon: 'rules', build: rulesPage },
  clusters: { title: 'Clusters', icon: 'cluster', build: clustersPage },
};

let user;
let content;
let current; // { element, refresh }

function brand() {
  return h('a', { class: 'brand', href: '#/overview' }, h('img', { src: 'icon.svg', alt: '' }), h('span', {}, 'noizr'));
}

function themeButton() {
  const root = document.documentElement;
  const button = h('button', {
    onclick: () => {
      root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
      localStorage.setItem('theme', root.dataset.theme);
      name();
    },
  });
  const name = () => { button.textContent = root.dataset.theme === 'dark' ? 'Light theme' : 'Dark theme'; };
  name();
  return button;
}

function showFrame() {
  content = h('main', {});
  app.replaceChildren(h('div', { class: 'frame' },
    h('div', { class: 'side' }, brand(),
      h('nav', { 'aria-label': 'Pages' }, Object.entries(pages).map(([name, page]) => h('a', { href: `#/${name}`, 'data-page': name }, icon(page.icon), page.title)))),
    h('header', { class: 'topbar' }, scopeControl,
      h('div', { class: 'who' }, h('span', { class: 'muted' }, user), themeButton(), h('button', {
        onclick: action(async () => { await api('POST', '/logout'); showLogin(); }),
      }, 'Sign out'))),
    content));
}

function route() {
  if (!user) return;
  const [, name, id] = location.hash.split('/');
  const page = pages[name];
  if (!page) {
    location.replace('#/overview');
    return;
  }
  document.title = `${page.title} · noizr`;
  for (const link of app.querySelectorAll('nav a')) {
    if (link.dataset.page === name) {
      link.setAttribute('aria-current', 'page');
      link.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    } else link.removeAttribute('aria-current');
  }
  // A single risk is shown whole, whatever cluster is chosen
  scopeControl.classList.toggle('off', !page.scoped || (name === 'risks' && Boolean(id)));
  const next = page.build(id && decodeURIComponent(id));
  const changed = next.element !== current?.element;
  current = next;
  if (changed) {
    content.replaceChildren(next.element);
    content.scrollTop = 0;
    refresh();
  }
}

function refresh() {
  current.refresh().catch((error) => notify(error.message));
}

function showLogin() {
  user = undefined;
  current = undefined;
  resetAlerts();
  resetRuntime();
  resetScope();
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
window.addEventListener('scope', () => { if (current) refresh(); });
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
