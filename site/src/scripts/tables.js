// A table region (src/lib/tables.mjs, the home's question table) is focusable
// so that a keyboard can scroll it. With this script it keeps its tab stop
// only while it has something to scroll; without it every region keeps one.
// A region is measured again whenever its size or its table's size can have
// changed (resize, a font loaded late, a <details> opened). Without
// ResizeObserver nothing is removed: every region keeps its tab stop.
const regions = [...document.querySelectorAll('.table-scroll')];

function measure(r) {
  if (r.scrollWidth > r.clientWidth + 1) r.setAttribute('tabindex', '0');
  else r.removeAttribute('tabindex');
}

if (regions.length && typeof ResizeObserver === 'function') {
  const observer = new ResizeObserver((entries) => {
    const seen = new Set();
    for (const e of entries) {
      const r = e.target.closest('.table-scroll');
      if (r && !seen.has(r)) {
        seen.add(r);
        measure(r);
      }
    }
  });
  for (const r of regions) {
    observer.observe(r);
    const table = r.querySelector('table');
    if (table) observer.observe(table);
    measure(r);
  }
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(() => regions.forEach(measure));
}
