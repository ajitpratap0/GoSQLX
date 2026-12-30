/** The code a blog post opens with, cut down to what fits beside its title on /blog/. */

const MIN_LINES = 6;
const MAX_LINES = 14;

export interface Excerpt {
  lang: string;
  code: string;
}

/** Remove the indentation shared by every non-blank line. */
function dedent(lines: string[]): string[] {
  const indents = lines.filter((l) => l.trim()).map((l) => l.length - l.trimStart().length);
  const shared = indents.length > 0 ? Math.min(...indents) : 0;
  return lines.map((l) => l.slice(shared));
}

/** A Go file without its package clause and imports; only the body of main when it has one. */
function withoutPreamble(lines: string[]): string[] {
  const main = lines.indexOf('func main() {');
  const end = lines.indexOf('}', main);
  if (main >= 0 && end > main) return dedent(lines.slice(main + 1, end));

  let start = 1;
  while (start < lines.length) {
    if (lines[start] === 'import (') {
      const close = lines.indexOf(')', start);
      if (close < 0) break;
      start = close + 1;
    } else if (lines[start].trim() === '' || lines[start].startsWith('import ')) start++;
    else break;
  }
  return lines.slice(start);
}

/**
 * First fenced block long enough to fill the preview, or else the longest one
 * (```text output is skipped). A complete Go file starts at the body of main, or
 * after its imports when it has none: the preamble says nothing about the post.
 */
export function openingCode(markdown: string): Excerpt | null {
  let longest: string[] = [];
  let longestLang = '';
  for (const [, lang, body] of markdown.matchAll(/^```(\w+)[^\n]*\n([\s\S]*?)^```[ \t]*$/gm)) {
    if (lang === 'text' || !body.trim()) continue;
    let lines = body.trimEnd().split('\n');
    if (lang === 'go' && lines[0].startsWith('package ')) lines = withoutPreamble(lines);
    if (lines.length <= longest.length) continue;
    longest = lines;
    longestLang = lang;
    if (lines.length >= MIN_LINES) break;
  }
  if (longest.length === 0) return null;
  return { lang: longestLang, code: longest.slice(0, MAX_LINES).join('\n').trimEnd() };
}
