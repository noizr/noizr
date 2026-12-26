import { h, number } from './dom.js';

const levels = ['critical', 'high', 'medium', 'low', 'unknown'];

// counts shows how many vulnerabilities there are of each severity
export function counts(values, all = true) {
  const shown = levels.filter((level) => values[level] > 0).slice(0, all ? levels.length : 2);
  if (shown.length === 0) return h('span', { class: 'muted' }, 'No known CVEs');
  return h('span', { class: 'counts' }, shown.map((level) => h('span', {
    class: 'severity', 'data-severity': level[0].toUpperCase() + level.slice(1),
  }, `${values[level].toLocaleString('en')} ${level === 'unknown' ? 'unrated' : level}`)));
}

// vulnerabilityTable lists vulnerabilities. usedBy names the programs they are in.
export function vulnerabilityTable(vulnerabilities) {
  const used = vulnerabilities.some((v) => v.usedBy);
  return h('div', { class: 'scroll' }, h('table', { class: 'vulnerabilities' },
    h('thead', {}, h('tr', {}, ['CVE', 'Severity', 'Package', 'Fixed in', used && 'In program'].filter(Boolean).map((t) => h('th', {}, t)))),
    h('tbody', {}, vulnerabilities.map((v) => h('tr', {},
      h('td', {}, v.link ? h('a', { href: v.link, target: '_blank', rel: 'noreferrer' }, v.id) : v.id,
        v.title && h('div', { class: 'muted small' }, v.title)),
      h('td', { 'data-severity': v.severity }, h('span', { class: 'severity' }, v.severity === 'Unknown' ? 'Unrated' : v.severity), v.score > 0 && h('span', { class: 'muted' }, ` ${v.score}`)),
      h('td', {}, v.package, h('div', { class: 'muted small' }, v.installed), v.path && h('div', { class: 'muted small mono' }, v.path)),
      h('td', {}, v.fixed || h('span', { class: 'muted' }, 'No fix yet')),
      used && h('td', {}, v.usedBy?.join(', ')))))));
}

export function endOfLife(scan) {
  return scan.endOfLife && h('p', { class: 'callout warn' }, `The image’s operating system, ${scan.os}, gets no more security updates.`);
}

export function fixable(scan) {
  const urgent = scan.fixable.critical + scan.fixable.high;
  return urgent > 0 && `An update fixes ${number(urgent, 'critical or high one', 'critical or high ones')}.`;
}
