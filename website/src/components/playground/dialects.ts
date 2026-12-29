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

export const DIALECT_NAMES = DIALECTS.map((d) => d.value);
export const dialectLabel = (value: string) => DIALECTS.find((d) => d.value === value)?.label ?? value;
