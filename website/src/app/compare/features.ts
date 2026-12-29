import { PROJECT } from '@/data/metrics';

/** Shown where the claim has not been assessed for that tool. */
export const NOT_ASSESSED = '\u2014';

export type Cell = string | boolean;

export interface Library {
  label: string;
  slug: string;
}

export interface FeatureRow {
  feature: string;
  /** GoSQLX first, then one value per entry of LIBRARIES. */
  values: [Cell, Cell, Cell, Cell, Cell, Cell];
}

export interface FeatureGroup {
  title: string;
  rows: FeatureRow[];
}

export const LIBRARIES: Library[] = [
  { label: 'pg_query_go', slug: 'pg-query-go' },
  { label: 'vitess-sqlparser', slug: 'vitess-sqlparser' },
  { label: 'sqlparser (xwb1989)', slug: 'xwb1989-sqlparser' },
  { label: 'TiDB parser', slug: 'tidb-parser' },
  { label: 'SQLFluff (Python)', slug: 'sqlfluff' },
];

const NA = NOT_ASSESSED;

export const FEATURE_GROUPS: FeatureGroup[] = [
  {
    title: 'Parsing',
    rows: [
      { feature: 'Language', values: ['Go', 'Go (C via CGo)', 'Go', 'Go', 'Go', 'Python'] },
      { feature: 'Dialects', values: [String(PROJECT.dialectCount), '1 (PostgreSQL)', '1 (MySQL)', '1 (MySQL)', '1 (MySQL)', 'Many'] },
      { feature: 'Zero-copy', values: [true, false, false, false, NA, NA] },
      { feature: 'Thread-safe', values: [true, true, true, true, NA, NA] },
    ],
  },
  {
    title: 'Building and running',
    rows: [
      { feature: 'Pure Go (no CGo)', values: [true, false, true, true, true, NA] },
      { feature: 'WASM support', values: [true, false, false, false, NA, NA] },
      { feature: 'Active maintenance', values: [true, true, true, false, true, true] },
    ],
  },
  {
    title: 'Tools included',
    rows: [
      { feature: 'SQL formatting', values: [true, false, false, false, NA, true] },
      { feature: 'SQL linting', values: [`Yes (${PROJECT.lintRuleCount} rules)`, false, false, false, false, 'Yes (own rule set)'] },
      { feature: 'SQL injection detection', values: [true, false, false, false, false, NA] },
      { feature: 'LSP server', values: [true, false, false, false, false, NA] },
      { feature: 'MCP server', values: [true, false, false, false, false, NA] },
    ],
  },
];

/** How GoSQLX and one library (an index into LIBRARIES) line up across every row. */
export function tally(groups: FeatureGroup[], library: number) {
  const counts = { same: 0, differ: 0, unknown: 0 };
  for (const { values } of groups.flatMap((g) => g.rows)) {
    const other = values[library + 1];
    if (other === NOT_ASSESSED) counts.unknown += 1;
    else if (other === values[0]) counts.same += 1;
    else counts.differ += 1;
  }
  return counts;
}
