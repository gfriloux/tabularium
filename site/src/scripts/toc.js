// Guide and reference pages. Without this script every link still works and
// nothing is marked; with it:
// - the table of contents marks the section being read;
// - the contents disclosure opens again when the window grows past 860px
//   (its summary is hidden there, so a closed one could not be reopened).
const links = [...document.querySelectorAll('[data-toc] a[href^="#"]')];
const targets = links.map((a) => document.getElementById(decodeURIComponent(a.hash.slice(1)))).filter(Boolean);

function mark() {
  const line = 120;
  let current = -1;
  targets.forEach((h, i) => {
    if (h.getBoundingClientRect().top <= line) current = i;
  });
  links.forEach((a, i) => a.classList.toggle('is-current', i === current));
}

let pending = false;
function soon() {
  if (pending) return;
  pending = true;
  requestAnimationFrame(() => {
    pending = false;
    mark();
  });
}

if (targets.length === links.length && links.length > 0) {
  mark();
  addEventListener('scroll', soon, { passive: true });
  addEventListener('resize', soon);
}

const wide = matchMedia('(min-width: 860px)');
const contents = document.querySelector('[data-contents]');
wide.addEventListener('change', (e) => {
  if (e.matches && contents) contents.open = true;
});
