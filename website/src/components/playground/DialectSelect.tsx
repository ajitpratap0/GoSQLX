export interface DialectOption {
  value: string;
  label: string;
}

export const DIALECTS: DialectOption[] = [
  { value: "generic", label: "Generic" },
  { value: "postgresql", label: "PostgreSQL" },
  { value: "mysql", label: "MySQL" },
  { value: "mariadb", label: "MariaDB" },
  { value: "sqlite", label: "SQLite" },
  { value: "sqlserver", label: "SQL Server" },
  { value: "oracle", label: "Oracle" },
  { value: "snowflake", label: "Snowflake" },
  { value: "bigquery", label: "BigQuery" },
  { value: "redshift", label: "Redshift" },
  { value: "clickhouse", label: "ClickHouse" },
];

export const dialectLabel = (value: string) => DIALECTS.find((d) => d.value === value)?.label ?? value;

/** A native select, so phones show their own picker. */
export default function DialectSelect({ id, label, value, onChange, compact = false }: {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  /** Hide the label text on phones; it stays available to screen readers. */
  compact?: boolean;
}) {
  return (
    <label htmlFor={id} className="flex items-center gap-2 text-sm text-fg-muted">
      <span className={compact ? "max-sm:sr-only" : ""}>{label}</span>
      <span className="relative">
        <select
          id={id}
          value={value}
          onChange={(e) => {
            onChange(e.target.value);
          }}
          className="min-h-9 cursor-pointer appearance-none rounded-lg border border-border-strong bg-bg-overlay py-1 pl-3 pr-8 text-sm text-fg transition-colors hover:border-fg-subtle pointer-coarse:min-h-11 pointer-coarse:text-base"
        >
          {DIALECTS.map((d) => (
            <option key={d.value} value={d.value}>
              {d.label}
            </option>
          ))}
        </select>
        <svg className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M6 9l6 6 6-6" />
        </svg>
      </span>
    </label>
  );
}
