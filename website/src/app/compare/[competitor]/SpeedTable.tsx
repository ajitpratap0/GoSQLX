import { SpeedBars } from './SpeedBars';

export interface SpeedRow {
  id: string;
  query: string;
  /** Median ns/op; null when the parser rejects the query. */
  gosqlx: number | null;
  other: number | null;
}

function formatNs(ns: number | null): string {
  return ns === null ? 'not supported' : `${Math.round(ns).toLocaleString('en-US')} ns`;
}

const Swatch = ({ color }: { color: string }) => (
  <span aria-hidden="true" className={`mr-2 inline-block h-2 w-2 rounded-full ${color}`} />
);

/** Measured parse times; the bars in each row share a scale, so their ratio is the real one. */
export function SpeedTable({ rows, other }: { rows: SpeedRow[]; other: string }) {
  return (
    <table className="w-full border-separate border-spacing-0 text-sm">
      <thead>
        <tr className="reveal text-fg-muted *:border-b *:border-border-strong">
          <th scope="col" className="py-3 pr-4 text-left font-medium">Query</th>
          <th scope="col" className="whitespace-nowrap py-3 pl-2 text-right text-xs font-medium text-fg sm:w-36 sm:text-sm"><Swatch color="bg-brand" />GoSQLX</th>
          <th scope="col" className="py-3 pl-2 text-right text-xs font-medium sm:w-44 sm:whitespace-nowrap sm:text-sm"><Swatch color="bg-fg-subtle" />{other}</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((row) => {
          const { gosqlx, other: theirs } = row;
          return (
            <tr key={row.id} className="reveal *:border-b *:border-border">
              <th scope="row" className="py-4 pr-4 text-left font-normal text-fg">
                {row.query}
                {/* No bars without a second figure: there is nothing to compare. */}
                {gosqlx !== null && theirs !== null && <SpeedBars gosqlx={gosqlx} other={theirs} />}
              </th>
              <td className="stat-number whitespace-nowrap py-4 pl-2 text-right align-bottom text-xs text-fg sm:text-sm">{formatNs(gosqlx)}</td>
              <td className="stat-number whitespace-nowrap py-4 pl-2 text-right align-bottom text-xs text-fg-muted sm:text-sm">{formatNs(theirs)}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
