// Small helpers to build the page. Text always becomes a text node, never HTML,
// because events contain whatever an attacker put into them.

export function h(tag, attributes, ...children) {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith('on')) element.addEventListener(name.slice(2), value);
    else if (name === 'value' || name === 'checked') element[name] = value;
    else element.setAttribute(name, value === true ? '' : value);
  }
  element.append(...children.flat(Infinity).filter((c) => c !== undefined && c !== null && c !== false));
  return element;
}

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export async function api(method, path, body) {
  let response;
  try {
    response = await fetch(`/api${path}`, {
      method,
      headers: { 'X-Noizr-Request': '1', ...(body && { 'Content-Type': 'application/json' }) },
      body: body && JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, 'noizr cannot be reached. Check your connection.');
  }
  const answer = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401 && path !== '/login') window.dispatchEvent(new Event('signedout'));
    throw new ApiError(response.status, answer.error || `The request failed with status ${response.status}.`);
  }
  return answer;
}

let noticeTimer;
export function notify(text) {
  const area = document.getElementById('notice');
  area.replaceChildren(h('div', {}, text));
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => area.replaceChildren(), 6000);
}

// action wraps a click handler: it blocks repeated clicks and reports errors
export function action(run) {
  return async (event) => {
    event.preventDefault();
    const button = event.submitter || event.currentTarget;
    if (button.disabled) return;
    button.disabled = true;
    try {
      await run(event);
    } catch (error) {
      notify(error.message);
    } finally {
      button.disabled = false;
    }
  };
}

const relative = new Intl.RelativeTimeFormat('en', { numeric: 'auto', style: 'short' });
export function ago(time) {
  if (!time) return h('span', {}, 'never');
  const date = new Date(time);
  const seconds = (date - Date.now()) / 1000;
  const [unit, size] = [['day', 86400], ['hour', 3600], ['minute', 60]].find(([, s]) => -seconds >= s) || ['second', 1];
  const text = -seconds < 5 ? 'now' : relative.format(Math.round(seconds / size), unit);
  return h('time', { datetime: date.toISOString(), title: date.toLocaleString() }, text);
}

export function number(n, one, many = `${one}s`) {
  return `${n.toLocaleString('en')} ${n === 1 ? one : many}`;
}

export function state(kind, text) {
  return h('span', { class: `state ${kind}` }, text);
}

export function openDialog(title, build) {
  const dialog = h('dialog', { 'aria-label': title });
  const close = () => dialog.close();
  dialog.append(build(close));
  dialog.addEventListener('close', () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
}

export function confirmDialog(title, text, button, run) {
  openDialog(title, (close) => h('form', { onsubmit: action(async () => { await run(); close(); }) },
    h('h2', {}, title), h('p', {}, text),
    h('footer', {}, h('button', { type: 'button', onclick: close }, 'Cancel'), h('button', { class: 'primary' }, button))));
}
