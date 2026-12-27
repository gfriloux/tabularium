// The "why" notes (`> [!NOTE]`, rendered as <aside class="why"> by
// src/lib/alerts.mjs) leave the body for the margin. A note that opens on a
// "why" question shows the question in bold.
export function takeWhys(html: string): { body: string; whys: string[] } {
  const whys: string[] = [];
  const body = html.replace(/<aside class="why">([\s\S]*?)<\/aside>\s*/g, (_, inner: string) => {
    const opens = /^\s*<p>(Why|Pourquoi)\s/.test(inner);
    const marked = opens
      ? inner.replace(/^(\s*<p>)((?:(?!<\/p>)[\s\S])*?\?)(?=\s)/, (_m, p: string, q: string) => `${p}<b>${q}</b>`)
      : inner;
    whys.push(`<aside class="why">${marked}</aside>`);
    return '';
  });
  return { body, whys };
}
