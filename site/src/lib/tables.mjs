// Each table of a Markdown page goes into its own scroll region: a wide table
// scrolls inside its box, never the page. The region is focusable, so a
// keyboard reaches what is off to the right, and named after the heading the
// table sits under (with its column headers when that heading has several
// tables), or the page's title (else "Table") when no heading precedes it.
const generic = { en: 'Table', fr: 'Tableau' };

function text(node) {
  if (node.type === 'text') return node.value;
  return (node.children ?? []).map(text).join('');
}

const clean = (s) => s.replace(/\s+/g, ' ').trim();

function headers(table) {
  const cells = [];
  (function walk(node) {
    if (cells.length) return;
    if (node.type === 'element' && node.tagName === 'tr') {
      for (const c of node.children) if (c.type === 'element' && c.tagName === 'th') cells.push(clean(text(c)));
      return;
    }
    for (const child of node.children ?? []) walk(child);
  })(table);
  return cells.filter(Boolean);
}

export default function tables() {
  return (tree, file) => {
    const path = String(file.path ?? file.history?.[0] ?? '');
    const locale = /[/\\]docs[/\\]fr[/\\]/.test(path) ? 'fr' : 'en';
    // Pass 1: the heading of each table, in document order.
    const found = [];
    let heading = null;
    (function walk(node, parent) {
      if (node.type === 'element' && /^h[1-6]$/.test(node.tagName)) heading = clean(text(node));
      if (node.type === 'element' && node.tagName === 'table') {
        found.push({ node, parent, heading });
        return;
      }
      for (const child of node.children ?? []) walk(child, node);
    })(tree, null);

    const perHeading = new Map();
    for (const f of found) perHeading.set(f.heading, (perHeading.get(f.heading) ?? 0) + 1);

    for (const { node, parent, heading: h } of found) {
      const cols = headers(node).join(', ');
      let label = h ?? file.data?.astro?.frontmatter?.title ?? generic[locale];
      if ((h === null || perHeading.get(h) > 1) && cols) label = `${label} (${cols})`;
      const wrapper = {
        type: 'element',
        tagName: 'div',
        properties: { className: ['table-scroll'], role: 'region', tabIndex: 0, ariaLabel: label },
        children: [node],
      };
      parent.children[parent.children.indexOf(node)] = wrapper;
    }
  };
}
