// The theme button of the header. Without this script the button stays hidden
// and the page follows the system (`prefers-color-scheme`). With it, a click
// forces the other theme through `data-theme` on <html> and keeps the choice
// under `tabularium:theme`; the inline script of Base.astro applies it before
// the first paint of the next page. A storage that refuses the write changes
// nothing here: the theme still applies to this page.
const button = document.querySelector('[data-theme-toggle]');
const root = document.documentElement;

if (button && typeof window.matchMedia === 'function') {
  const system = window.matchMedia('(prefers-color-scheme: dark)');
  const forced = () => (root.dataset.theme === 'dark' || root.dataset.theme === 'light' ? root.dataset.theme : null);
  const current = () => forced() ?? (system.matches ? 'dark' : 'light');

  // The label names what a click does, so it follows the theme on screen.
  function label() {
    const text = current() === 'dark' ? button.dataset.toLight : button.dataset.toDark;
    button.setAttribute('aria-label', text);
    button.title = text;
  }

  button.addEventListener('click', () => {
    const next = current() === 'dark' ? 'light' : 'dark';
    root.dataset.theme = next;
    try {
      localStorage.setItem('tabularium:theme', next);
    } catch {
      // Private mode or a full storage: the choice lasts for this page only.
    }
    label();
  });
  system.addEventListener('change', label);

  label();
  button.hidden = false;
}
