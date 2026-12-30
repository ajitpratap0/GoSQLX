import { PROJECT } from '@/data/metrics';
import { NOT_ASSESSED, type FeatureGroup, type Library } from './matrix';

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
