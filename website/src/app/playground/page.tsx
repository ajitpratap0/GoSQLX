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
      {/* The negative margin halves the footer's own 6rem gap. */}
      <div className="home-width -mb-12 pb-4 pt-6 sm:pt-8">
        <h1 className="mb-3 text-sm font-medium tracking-normal text-fg-muted">
          SQL playground. GoSQLX is a Go library that understands SQL; this is it, running in your browser.
        </h1>
        <PlaygroundLoader />
        <noscript>
          <p className="mt-4 text-sm text-warn">
            These are the answers for the first example. Trying your own SQL needs JavaScript, because GoSQLX runs here as WebAssembly.
          </p>
        </noscript>
      </div>
    </>
  );
}
