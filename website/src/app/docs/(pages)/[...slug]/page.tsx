import { notFound } from 'next/navigation';
import Link from 'next/link';
import type { Metadata } from 'next';
import { pageMeta } from '@/lib/seo';
import { getDocBySlug, getDocSlugs, getAdjacentDocs, extractHeadings, stripCodeFences } from '@/lib/docs';
import { DOCS_SIDEBAR, docsCategoryAnchor } from '@/lib/constants';
import { docMarkdownPath } from '@/lib/llms';
import { PROJECT } from '@/data/metrics';
import { SwapOnNavigate } from '@/components/docs/SwapOnNavigate';
import { Toc } from '@/components/docs/Toc';
import { DocNavigation } from '@/components/docs/DocNavigation';
import { JsonLd } from '@/components/JsonLd';
import { renderMarkdown } from '@/lib/markdown';

function getReadingTime(text: string): number {
  const words = stripCodeFences(text).trim().split(/\s+/).length;
  return Math.max(1, Math.ceil(words / 200));
}

function formatDate(iso: string): string {
  return new Date(iso).toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    timeZone: 'UTC',
  });
}

/** The leading `# Title` line and everything after it. A doc without one has an empty title. */
function splitTitle(content: string): [title: string, body: string] {
  const match = content.match(/^\s*(# .+)(?:\r?\n|$)/);
  return match ? [match[1], content.slice(match[0].length)] : ['', content];
}

interface PageProps {
  params: Promise<{ slug: string[] }>;
}

export async function generateStaticParams() {
  return getDocSlugs().map((slug) => ({
    slug: slug.split('/'),
  }));
}

export async function generateMetadata({ params }: PageProps): Promise<Metadata> {
  const { slug } = await params;
  const slugStr = slug.join('/');
  const doc = getDocBySlug(slugStr);
  if (!doc) return { title: { absolute: 'Page not found | GoSQLX' } };

  const meta = pageMeta({
    title: `${doc.label} (Docs)`,
    description: doc.description,
    path: `/docs/${slugStr}/`,
    image: { url: `/og/docs/${slugStr}/`, alt: `${doc.label} (GoSQLX docs)` },
  });
  return {
    ...meta,
    alternates: {
      ...meta.alternates,
      types: { ...meta.alternates?.types, 'text/markdown': docMarkdownPath(slugStr) },
    },
  };
}

export default async function DocPage({ params }: PageProps) {
  const { slug } = await params;
  const slugStr = slug.join('/');
  const doc = getDocBySlug(slugStr);

  if (!doc) notFound();

  const headings = extractHeadings(doc.content);
  const { prev, next } = getAdjacentDocs(slugStr);
  const readingTime = getReadingTime(doc.content);

  // The page header sits between the title and the text, so the two are rendered apart.
  const [title, body] = splitTitle(doc.content);
  const [titleContent, content] = await Promise.all([renderMarkdown(title), renderMarkdown(body)]);

  // Build breadcrumb
  const categoryItem = DOCS_SIDEBAR.find((g) =>
    g.items.some((i) => i.slug === slugStr)
  );

  const breadcrumbItems: Array<{ '@type': string; position: number; name: string; item: string }> = [
    { '@type': 'ListItem', position: 1, name: 'Home', item: 'https://gosqlx.dev/' },
    { '@type': 'ListItem', position: 2, name: 'Documentation', item: 'https://gosqlx.dev/docs/' },
    {
      '@type': 'ListItem',
      position: 3,
      name: doc.title,
      item: `https://gosqlx.dev/docs/${slugStr}/`,
    },
  ];

  const breadcrumbJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'BreadcrumbList',
    itemListElement: breadcrumbItems,
  };

  const articleJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'TechArticle',
    headline: doc.title,
    description: `GoSQLX documentation: ${doc.label}.`,
    url: `https://gosqlx.dev/docs/${slugStr}/`,
    dateModified: doc.modifiedAt,
    inLanguage: 'en',
    author: { '@type': 'Organization', name: 'GoSQLX', url: 'https://gosqlx.dev' },
    publisher: { '@type': 'Organization', name: 'GoSQLX', url: 'https://gosqlx.dev' },
    mainEntityOfPage: { '@type': 'WebPage', '@id': `https://gosqlx.dev/docs/${slugStr}/` },
  };

  return (
    <>
      <JsonLd data={[breadcrumbJsonLd, articleJsonLd]} />
      <div className="docs-page min-w-0 flex-1 px-4 sm:px-6 lg:px-12 lg:pt-10">
        <Toc headings={headings} variant="collapsible" />

        <SwapOnNavigate>
        {/* Breadcrumbs */}
        <nav aria-label="Breadcrumb" className="mb-4 text-sm max-lg:pt-6 text-fg-muted">
          <ol className="flex min-w-0 items-center gap-2 whitespace-nowrap">
            <li className="shrink-0">
              <Link href="/docs" className="hover:text-fg transition-colors">
                Docs
              </Link>
            </li>
            {categoryItem && (
              <>
                <li aria-hidden="true" className="shrink-0">/</li>
                <li className="shrink-0">
                  <Link
                    href={`/docs#${docsCategoryAnchor(categoryItem.category)}`}
                    className="hover:text-fg transition-colors"
                  >
                    {categoryItem.category}
                    <span className="sr-only"> section</span>
                  </Link>
                </li>
              </>
            )}
            <li aria-hidden="true" className="shrink-0">/</li>
            <li className="min-w-0 truncate text-fg-muted" title={doc.label} aria-current="page">{doc.label}</li>
          </ol>
        </nav>

        <header className="mb-8 border-b border-border pb-8">
          <div className="docs-title prose prose-dark max-w-none">{titleContent}</div>
          <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-1 text-sm text-fg-muted">
            <span>{readingTime} min read</span>
            {doc.modifiedAt && (
              <span>
                Last updated{' '}
                <time dateTime={doc.modifiedAt}>{formatDate(doc.modifiedAt)}</time>
              </span>
            )}
            <span className="font-mono text-[0.8125rem]">{PROJECT.version}</span>
            <a href={docMarkdownPath(slugStr)} className="docs-meta-link">
              View as Markdown
            </a>
            <a
              href={`https://github.com/ajitpratap0/GoSQLX/edit/main/${doc.file}`}
              target="_blank"
              rel="noopener noreferrer"
              className="docs-meta-link"
            >
              Edit this page
            </a>
          </div>
        </header>

        {/* Content */}
        <article className="docs-article prose prose-invert prose-dark max-w-none prose-code:before:content-none prose-code:after:content-none">
          {content}
        </article>

        {/* Prev / Next */}
        <DocNavigation prev={prev} next={next} />
        </SwapOnNavigate>
      </div>

      {/* Table of Contents */}
      <div className="hidden w-64 shrink-0 py-10 pr-6 xl:block">
        <Toc headings={headings} />
      </div>
    </>
  );
}
