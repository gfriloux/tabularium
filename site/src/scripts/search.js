// The search dialog of the header. Without this script the search button stays
// hidden and the page reads and navigates as is. With it, the button opens a
// modal dialog (Escape closes it, focus comes back to the button) holding
// Pagefind's default UI, loaded from the site's own dist/pagefind/ on the first
// opening. Pagefind picks the index of the page's language (<html lang>).
const open = document.querySelector('[data-search-open]');
const dialog = document.getElementById('search');

if (open && dialog && typeof dialog.showModal === 'function') {
  const status = dialog.querySelector('.search-status');
  const label = dialog.querySelector('#search-name');
  const close = dialog.querySelector('[data-search-close]');
  const { bundle, base, loading, failed } = dialog.dataset;
  let ready = null;

  const input = () => dialog.querySelector('.pagefind-ui__search-input');

  function load() {
    // A failed attempt leaves nothing behind: its <link> and <script> are
    // removed, so a retry adds one of each again.
    const css = document.createElement('link');
    const script = document.createElement('script');
    return new Promise((resolve, reject) => {
      css.rel = 'stylesheet';
      css.href = `${bundle}pagefind-ui.css`;
      document.head.append(css);
      script.src = `${bundle}pagefind-ui.js`;
      script.onload = resolve;
      script.onerror = reject;
      document.head.append(script);
    })
      .then(() => {
        // eslint-disable-next-line no-undef
        new PagefindUI({ element: '#search-ui', bundlePath: bundle, baseUrl: base, showImages: false, showSubResults: true, autofocus: true });
        const field = input();
        if (!field) throw new Error('no search field');
        // The visible title of the dialog is the field's label.
        field.id = 'search-input';
        label.htmlFor = 'search-input';
        status.textContent = '';
      })
      .catch((error) => {
        css.remove();
        script.remove();
        dialog.querySelector('#search-ui').replaceChildren();
        throw error;
      });
  }

  open.hidden = false;
  open.addEventListener('click', () => {
    dialog.showModal();
    if (!ready) {
      status.textContent = loading;
      ready = load().catch(() => {
        status.textContent = failed;
        ready = null;
      });
    }
    ready?.then(() => input()?.focus());
  });
  close.addEventListener('click', () => dialog.close());
  // A click on the backdrop (the dialog element itself, outside its box) closes.
  dialog.addEventListener('click', (event) => {
    if (event.target !== dialog) return;
    const box = dialog.getBoundingClientRect();
    const inside = event.clientX >= box.left && event.clientX <= box.right && event.clientY >= box.top && event.clientY <= box.bottom;
    if (!inside) dialog.close();
  });
  dialog.addEventListener('close', () => open.focus());
}
