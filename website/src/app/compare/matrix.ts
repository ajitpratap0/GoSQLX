/** Types and counting for the feature matrix. No imports, so scripts/compareMatrix.test.mjs can load it. */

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

/** How one library's value in a row relates to GoSQLX's. */
function compare({ values }: FeatureRow, library: number) {
  const other = values[library + 1];
  if (other === NOT_ASSESSED) return 'unknown';
  return other === values[0] ? 'same' : 'differ';
}

/** How GoSQLX and one library (an index into LIBRARIES) line up across every row. */
export function tally(groups: FeatureGroup[], library: number) {
  const counts = { same: 0, differ: 0, unknown: 0 };
  for (const row of groups.flatMap((g) => g.rows)) counts[compare(row, library)] += 1;
  return counts;
}

/** The rows where one library does not match GoSQLX, including those not assessed. Empty groups are left out. */
export function differing(groups: FeatureGroup[], library: number): FeatureGroup[] {
  return groups
    .map((g) => ({ ...g, rows: g.rows.filter((row) => compare(row, library) !== 'same') }))
    .filter((g) => g.rows.length > 0);
}
