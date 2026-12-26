// Runs before the page is drawn, so that it doesn't flash in the wrong theme
document.documentElement.dataset.theme = localStorage.getItem('theme') === 'light' ? 'light' : 'dark';
