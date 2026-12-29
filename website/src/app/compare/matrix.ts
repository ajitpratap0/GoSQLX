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

/** The rows where one library does not match GoSQLX, including those not assessed. Empty groups are left out. */
export function differing(groups: FeatureGroup[], library: number): FeatureGroup[] {
  return groups
    .map((g) => ({ ...g, rows: g.rows.filter(({ values }) => values[library + 1] !== values[0]) }))
    .filter((g) => g.rows.length > 0);
}
