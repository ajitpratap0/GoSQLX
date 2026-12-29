/**
 * The code a blog post opens with, cut down to what fits beside its title on
 * /blog/. SERVER-ONLY: highlighted at build time, ships no highlighter.
 */
import { getHighlighter, resolveLang, THEME_NAME } from './highlight';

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

/**
 * First fenced block long enough to fill the preview, or else the longest one
 * (```text output is skipped). A complete Go file starts at the body of main, or
 * after its imports when it has none: the preamble says nothing about the post.
 */
export function openingCode(markdown: string): Excerpt | null {
  let longest: string[] = [];
  let longestLang = '';
  for (const [, lang, body] of markdown.matchAll(/^```(\w+)\n([\s\S]*?)^```[ \t]*$/gm)) {
    if (lang === 'text') continue;
    let lines = body.trimEnd().split('\n');
    if (lines[0].startsWith('package ')) {
      const main = lines.indexOf('func main() {');
      lines = main >= 0 ? dedent(lines.slice(main + 1, lines.indexOf('}', main))) : lines.slice(lines.indexOf(')') + 2);
    }
    if (lines.length <= longest.length) continue;
    longest = lines;
    longestLang = lang;
    if (lines.length >= MIN_LINES) break;
  }
  if (longest.length === 0) return null;
  return { lang: longestLang, code: longest.slice(0, MAX_LINES).join('\n').trimEnd() };
}

/** Highlighted markup of an excerpt, without the <pre> (the preview supplies its own frame). */
export async function highlightExcerpt({ lang, code }: Excerpt): Promise<string> {
  const highlighter = await getHighlighter();
  // Shiki escapes all source text; the input is this repository's own articles.
  return highlighter.codeToHtml(code, {
    lang: resolveLang(highlighter, lang),
    theme: THEME_NAME,
    structure: 'inline',
  });
}
