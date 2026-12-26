// Outline icons, drawn with one path each on a 24 by 24 grid
const paths = {
  overview: 'M4 4h7v7H4zM13 4h7v4h-7zM13 11h7v9h-7zM4 14h7v6H4z',
  risks: 'M12 3l9 16H3zM12 10v4M12 16.5v.5',
  map: 'M6 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 12a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM9 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM8.8 7l6.4 1.2M7 9l1.4 6M16 11.5l-5 4.5',
  alert: 'M6 16v-5a6 6 0 0 1 12 0v5l2 2H4zM10 21h4',
  runtime: 'M4 5h16v14H4zM8 10l3 2.5-3 2.5M13 15h3',
  rules: 'M4 7h9M17 7h3M4 17h3M11 17h9M15 5v4M9 15v4',
  cluster: 'M4 4h16v6H4zM4 14h16v6H4zM8 7v.01M8 17v.01',
  workload: 'M4 8l8-4 8 4-8 4zM4 12l8 4 8-4M4 16l8 4 8-4',
  machine: 'M4 5h16v11H4zM9 20h6M12 16v4',
  image: 'M4 7l8-4 8 4v10l-8 4-8-4zM4 7l8 4 8-4M12 11v10',
  program: 'M5 6l6 6-6 6M13 18h6',
  cve: 'M12 3l8 3v6c0 5-3.5 7.5-8 9-4.5-1.5-8-4-8-9V6zM9.5 9.5l5 5M14.5 9.5l-5 5',
  file: 'M6 3h8l4 4v14H6zM14 3v4h4',
  connection: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',
  update: 'M12 19V6M6 12l6-6 6 6',
  more: 'M6 12v.01M12 12v.01M18 12v.01',
};

export function svg(tag, attributes, ...children) {
  const element = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
  element.append(...children);
  return element;
}

export function icon(name) {
  return svg('svg', { class: 'icon', viewBox: '0 0 24 24', 'aria-hidden': 'true' }, svg('path', { d: paths[name] || paths.more }));
}

// level shows a severity as rising bars, like those in noizr's logo
export function level(severity) {
  const lit = { Critical: 4, High: 3, Medium: 2 }[severity] || 1;
  return svg('svg', { class: 'level', viewBox: '0 0 26 20', 'aria-hidden': 'true' },
    ...['M3 14v3', 'M10 10v7', 'M17 6v11', 'M24 2v15'].map((d, i) => svg('path', { d, class: i < lit ? '' : 'off' })));
}
