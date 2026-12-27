// GitHub alerts of the step pages: `> [!TIP]` is the "done when" box,
// `> [!NOTE]` a "why" note. Other blockquotes are left as they are.
const kinds = { TIP: 'done', NOTE: 'why' };

function convert(node) {
  const first = node.children[0];
  const text = first?.type === 'paragraph' ? first.children[0] : null;
  if (text?.type !== 'text') return;
  const m = text.value.match(/^\[!(TIP|NOTE)\][ \t]*(\r?\n)?/);
  if (!m) return;
  text.value = text.value.slice(m[0].length);
  if (text.value === '') first.children.shift();
  // A soft break left at the start of the paragraph would render as a space.
  if (first.children[0]?.type === 'break') first.children.shift();
  if (first.children.length === 0) node.children.shift();
  node.data = { ...node.data, hName: 'aside', hProperties: { className: [kinds[m[1]]] } };
}

function walk(node) {
  if (node.type === 'blockquote') convert(node);
  for (const child of node.children ?? []) walk(child);
}

export default function alerts() {
  return (tree) => walk(tree);
}
