// Progress through the start path, kept in this browser only: the slugs of
// the steps ticked done, as a JSON array under `tabularium:start`. Nothing is
// sent anywhere. When storage is unavailable or holds something else, the
// page behaves as if no step was done.
const key = 'tabularium:start';

function read() {
  try {
    const value = JSON.parse(localStorage.getItem(key) ?? '[]');
    return Array.isArray(value) ? value.filter((slug) => typeof slug === 'string') : [];
  } catch {
    return [];
  }
}

function write(list) {
  try {
    localStorage.setItem(key, JSON.stringify(list));
    return true;
  } catch {
    return false;
  }
}

function paint(done) {
  for (const item of document.querySelectorAll('[data-rail] li[data-step]')) {
    const on = done.includes(item.dataset.step);
    item.classList.toggle('done', on);
    const state = item.querySelector('[data-state]');
    if (state) state.textContent = on ? state.dataset.label : '';
  }
  const box = document.querySelector('input[data-done-step]');
  if (box) box.checked = done.includes(box.dataset.doneStep);
}

function start() {
  paint(read());
  const box = document.querySelector('input[data-done-step]');
  // Shipped hidden: without this script it would tick and save nothing.
  if (box) box.hidden = false;
  box?.addEventListener('change', () => {
    const slug = box.dataset.doneStep;
    const list = read().filter((s) => s !== slug);
    if (box.checked) list.push(slug);
    // Nothing saved: the box goes back, as if nothing was done.
    if (write(list)) paint(list);
    else box.checked = !box.checked;
  });
  // A page shown again from the back-forward cache, or progress changed in
  // another tab.
  addEventListener('pageshow', (event) => {
    if (event.persisted) paint(read());
  });
  addEventListener('storage', (event) => {
    if (event.key === key || event.key === null) paint(read());
  });
}

start();
