import type { Metadata } from 'next';
import { pageMeta } from '@/lib/seo';
import { getReleaseSummaries } from '@/lib/blog';
import { ReleaseList } from './ReleaseList';
import { JsonLd } from '@/components/JsonLd';
import { pageJsonLd } from '@/lib/jsonld';

export const metadata: Metadata = pageMeta({
  title: 'Changelog',
  description:
    'GoSQLX changelog: release notes covering new features, improvements and bug fixes across every version of the Go SQL parsing SDK and its CLI.',
  path: '/changelog/',
});

const jsonLd = pageJsonLd({
  name: 'GoSQLX Changelog',
  description: metadata.description as string,
  path: '/changelog/',
  crumbs: [{ name: 'Changelog', path: '/changelog/' }],
});

export default function ChangelogPage() {
  return (
    <>
      <JsonLd data={jsonLd} />
      <div className="home-width pt-12 sm:pt-16">
        <header className="leaves mb-10 max-w-2xl sm:mb-12">
          <h1 className="text-4xl font-bold sm:text-5xl">Changelog</h1>
          <p className="mt-4 text-base text-fg-muted text-pretty sm:text-lg">
            Every GoSQLX release, newest first. Pick the version you use to see what changed since. New
            releases are also in the{' '}
            <a
              href="/changelog/feed.xml"
              className="text-accent underline decoration-accent/50 underline-offset-2 hover:decoration-accent"
            >
              RSS feed
            </a>
            .
          </p>
        </header>

        <ReleaseList releases={getReleaseSummaries()} />
      </div>
    </>
  );
}
