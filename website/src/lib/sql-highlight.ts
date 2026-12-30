export type SqlSegment = { text: string; cls: string };

const TOKEN =
  /('(?:[^']|'')*')|([`"][^`"]*[`"])|(\b\d+(?:\.\d+)?\b)|(\b(?:SELECT|TOP|FROM|LEFT|RIGHT|INNER|OUTER|JOIN|ON|WHERE|GROUP|ORDER|BY|HAVING|LIMIT|OFFSET|FETCH|FIRST|NEXT|LAST|NULLS|ROWS|ONLY|AS|AND|OR|NOT|IN|IS|NULL|DESC|ASC|WITH|UNION|ALL|DISTINCT|CASE|WHEN|THEN|ELSE|END|INSERT|INTO|VALUES|UPDATE|SET|DELETE|TRUE|FALSE)\b)|(\b[A-Za-z_]\w*(?=\())/gi;

/**
 * Colours SQL for the homepage demos with the same tokens as the Shiki code
 * blocks. It only colours: the segments always join back to the input.
 * The full highlighter (pkg/highlight) runs in the playground.
 */
export function highlightSql(sql: string): SqlSegment[] {
  const out: SqlSegment[] = [];
  let last = 0;
  for (const match of sql.matchAll(TOKEN)) {
    const index = match.index;
    if (index > last) out.push({ text: sql.slice(last, index), cls: 'text-fg' });
    const [text, str, quoted, num, keyword] = match;
    const cls = str ? 'text-ok' : quoted ? 'text-fg' : num ? 'text-cyan' : keyword ? 'text-accent' : 'text-accent-warm';
    out.push({ text, cls });
    last = index + text.length;
  }
  if (last < sql.length) out.push({ text: sql.slice(last), cls: 'text-fg' });
  return out;
}
