import { PROJECT, REALWORLD_CORPUS, REALWORLD_STATUS, type RealWorldDialect } from '@/data/metrics';
import { DialectSwitcher } from '@/components/home/DialectSwitcher';
import { SectionHeading } from '@/components/home/SectionHeading';

const COMPAT_PATH = '/docs/reference/sql-compatibility/';

interface Dialect {
  name: string;
  /** The dialect string passed to the parser (docs/SQL_COMPATIBILITY.md, "Supported Dialects"). */
  key: RealWorldDialect;
  /**
   * Heading slug of this dialect's "Known Gaps by Dialect" section in
   * docs/SQL_COMPATIBILITY.md (github-slugger of the "####" heading).
   */
  anchor: string;
}

const DIALECTS: Dialect[] = [
  { name: 'PostgreSQL', key: 'postgresql', anchor: 'postgresql-default-best-supported' },
  { name: 'MySQL', key: 'mysql', anchor: 'mysql' },
  { name: 'MariaDB', key: 'mariadb', anchor: 'mariadb' },
  { name: 'SQL Server', key: 'sqlserver', anchor: 'sql-server-t-sql' },
  { name: 'Oracle', key: 'oracle', anchor: 'oracle' },
  { name: 'SQLite', key: 'sqlite', anchor: 'sqlite' },
  { name: 'Snowflake', key: 'snowflake', anchor: 'snowflake' },
  { name: 'ClickHouse', key: 'clickhouse', anchor: 'clickhouse' },
];

export function DialectShowcase() {
  return (
    <section aria-labelledby="dialects-heading" className="home-section">
      <div className="home-width">
        <DialectSwitcher
          dialects={DIALECTS.map(({ name, key, anchor }) => ({
            name,
            key,
            href: `${COMPAT_PATH}#${anchor}`,
            corpus: REALWORLD_CORPUS.perDialect[key],
          }))}
          corpusStatus={REALWORLD_STATUS}
        >
          <SectionHeading id="dialects-heading" title={`${PROJECT.dialectCount} SQL dialects, one parser`} pinned>
            Scroll or pick a database to see the same MySQL query rewritten for it.
          </SectionHeading>
        </DialectSwitcher>
      </div>
    </section>
  );
}
