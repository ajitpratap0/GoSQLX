/** SERVER-ONLY: excerpts are highlighted at build time, so no highlighter ships. */
import { getHighlighter, resolveLang, THEME_NAME } from './highlight';
import type { Excerpt } from './opening-code';

/** A run of code in one colour: the text and its CSS colour. */
export type CodeRun = [text: string, color?: string];

/** An excerpt as coloured runs, which the preview renders as plain React text. */
export async function highlightExcerpt({ lang, code }: Excerpt): Promise<CodeRun[]> {
  const highlighter = await getHighlighter();
  const { tokens } = highlighter.codeToTokens(code, {
    lang: resolveLang(highlighter, lang) as 'text',
    theme: THEME_NAME,
  });
  const runs: CodeRun[] = [];
  tokens.forEach((line, i) => {
    if (i > 0) runs.push(['\n']);
    for (const { content, color } of line) runs.push([content, color]);
  });
  return runs;
}
