// The colour tokens of both themes: every pair of text and background the
// site uses keeps a readable contrast, and the dark values, written twice in
// tokens.css (media query and data-theme), stay identical.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const css = readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), '../src/styles/tokens.css'), 'utf8');

// The declarations of the rule whose selector is `selector`, as { name: value }.
function block(selector) {
  const at = css.indexOf(`${selector} {`);
  assert.ok(at >= 0, `tokens.css has no rule ${selector}`);
  const body = css.slice(css.indexOf('{', at) + 1, css.indexOf('}', at));
  const out = {};
  for (const m of body.matchAll(/(--[a-z-]+)\s*:\s*([^;]+);/g)) out[m[1]] = m[2].trim();
  return out;
}

const light = block(':root');
const media = block(":root:not([data-theme='light'])");
const forced = block(":root[data-theme='dark']");
const dark = { ...light, ...forced };

function luminance(hex) {
  assert.match(hex, /^#[0-9a-f]{6}$/i, `${hex} is not a six-digit colour`);
  const [r, g, b] = [1, 3, 5].map((i) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function ratio(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

// [text, background, minimum]. 4.5 for text, 3 for a shape that carries a
// state (the knob of the rail).
const pairs = [
  ['--ink', '--paper', 4.5],
  ['--mute', '--paper', 4.5],
  ['--verdigris', '--paper', 4.5],
  ['--bronze-deep', '--paper', 4.5],
  ['--note-ink', '--paper', 4.5],
  ['--ink', '--sand', 4.5],
  ['--mute', '--sand', 4.5],
  ['--verdigris', '--sand', 4.5],
  ['--ink', '--surface', 4.5],
  ['--mute', '--surface', 4.5],
  ['--ink', '--tint', 4.5],
  ['--ink', '--done', 4.5],
  ['--on-dark', '--well', 4.5],
  ['--on-dark', '--deep', 4.5],
  ['--pale', '--deep', 4.5],
  ['--on-dark', '--deeper', 4.5],
  ['--pale', '--deeper', 4.5],
  ['--bronze', '--deeper', 4.5],
  ['--deeper', '--bronze', 4.5],
  ['--paper', '--verdigris', 4.5],
  ['--paper', '--go-hover', 4.5],
  ['--paper', '--go-active', 4.5],
  ['--knob', '--paper', 3],
];

for (const [name, theme] of [
  ['light', light],
  ['dark', dark],
]) {
  test(`contrast: every pair of the ${name} theme`, () => {
    for (const [text, background, minimum] of pairs) {
      const got = ratio(theme[text], theme[background]);
      assert.ok(got >= minimum, `${name}: ${text} ${theme[text]} on ${background} ${theme[background]} is ${got.toFixed(2)}, under ${minimum}`);
    }
  });
}

// The code highlighter's colours (astro.config.mjs) sit on --well.
test('contrast: the code colours on the well of both themes', () => {
  const config = readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), '../astro.config.mjs'), 'utf8');
  const colours = [...config.matchAll(/foreground: '(#[0-9a-f]{6})'/gi)].map((m) => m[1]);
  assert.ok(colours.length >= 5, `only ${colours.length} code colours found in astro.config.mjs`);
  for (const [name, theme] of [
    ['light', light],
    ['dark', dark],
  ]) {
    for (const colour of colours) {
      const got = ratio(colour, theme['--well']);
      assert.ok(got >= 4.5, `${name}: code colour ${colour} on --well ${theme['--well']} is ${got.toFixed(2)}, under 4.5`);
    }
  }
});

test('dark values: the media query and data-theme hold the same declarations', () => {
  assert.deepEqual(media, forced);
  assert.ok(Object.keys(forced).length > 0);
});

test('dark values: only tokens the light theme declares', () => {
  for (const name of Object.keys(forced)) assert.ok(name in light, `${name} is not declared in :root`);
});

test('both dark rules set color-scheme', () => {
  assert.equal((css.match(/color-scheme: dark;/g) || []).length, 2);
  assert.match(css, /color-scheme: light;/);
});
