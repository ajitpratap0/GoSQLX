/** SERVER-ONLY: excerpts are highlighted at build time, so no highlighter ships. */
import { getHighlighter, resolveLang, THEME_NAME } from './highlight';
import type { Excerpt } from './opening-code';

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
