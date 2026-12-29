import type { Metadata } from 'next';
import { pageMeta } from '@/lib/seo';
import PlaygroundLoader from './PlaygroundLoader';
import { ServiceWorkerRegister } from '@/components/ServiceWorkerRegister';
import { JsonLd } from '@/components/JsonLd';
import { pageJsonLd } from '@/lib/jsonld';
import { PROJECT } from '@/data/metrics';

export const metadata: Metadata = pageMeta({
  title: 'SQL Playground',
  description:
    'Try GoSQLX in your browser: parse SQL into an AST, format, lint and analyze it, or transpile it between dialects, with no install and no server round trip.',
  path: '/playground/',
});

const jsonLd = pageJsonLd({
  name: 'GoSQLX SQL Playground',
  description: metadata.description as string,
  path: '/playground/',
  crumbs: [{ name: 'Playground', path: '/playground/' }],
  extra: [
    {
      '@context': 'https://schema.org',
      '@type': 'WebApplication',
      name: 'GoSQLX SQL Playground',
      url: 'https://gosqlx.dev/playground/',
      applicationCategory: 'DeveloperApplication',
      operatingSystem: 'Any (WebAssembly-capable browser)',
      browserRequirements: 'Requires JavaScript and WebAssembly',
      softwareVersion: PROJECT.version.replace(/^v/, ''),
      offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
      isAccessibleForFree: true,
    },
  ],
});

export default function PlaygroundPage() {
  return (
    <>
      <JsonLd data={jsonLd} />
      {/* Let useWasm start the download on mount. A preload here also runs
          when another page prefetches this route. */}
      <ServiceWorkerRegister />
      {/* On wide screens the playground fills the rest of the first screen.
          The negative margin halves the footer's own 6rem gap. */}
      <div className="home-width -mb-12 flex flex-col pb-4 lg:h-[calc(100dvh-4rem)] lg:min-h-[38rem]">
        <div className="py-5">
          <h1 className="text-2xl text-fg">Online Go SQL parser playground</h1>
          <p className="mt-1 max-w-4xl text-sm text-fg-muted">
            Parse, format, lint, analyze and transpile SQL for PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite, Snowflake and ClickHouse.
            GoSQLX runs in your browser as WebAssembly, so your SQL stays on your machine.
          </p>
          <noscript>
            <p className="mt-2 text-sm text-warn">
              The playground runs GoSQLX as WebAssembly and needs JavaScript
              enabled. Without it, see the documentation at /docs/ for usage
              examples.
            </p>
          </noscript>
        </div>
        <div className="min-h-0 flex-1">
          <PlaygroundLoader />
        </div>
      </div>
    </>
  );
}
