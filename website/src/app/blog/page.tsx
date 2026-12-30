import type { Metadata } from 'next';
import Link from 'next/link';
import { pageMeta } from '@/lib/seo';
import { articleHref, getAllArticles } from '@/lib/articles';
import { SITE_URL } from '@/lib/site';
import { JsonLd } from '@/components/JsonLd';
import { highlightExcerpt } from '@/lib/article-excerpt';
import { openingCode } from '@/lib/opening-code';
import { ArticleBrowser, type BrowserItem } from './ArticleBrowser';
import { formatArticleDate } from './format-date';

export const metadata: Metadata = pageMeta({
  title: 'GoSQLX Blog: Go SQL Parsing, Linting & Benchmarks',
  description:
    'GoSQLX engineering blog: how the zero-copy SQL tokenizer and pooled parser work, benchmark methodology, and guides to linting and securing SQL in Go.',
  path: '/blog/',
  absolute: true,
});

export default async function BlogIndexPage() {
  const articles = getAllArticles();
  const items: BrowserItem[] = await Promise.all(
    articles.map(async (a) => {
      const excerpt = openingCode(a.content);
      return {
        href: articleHref(a.slug),
        title: a.title,
        description: a.description,
        date: a.date,
        dateLabel: formatArticleDate(a.date),
        readingMinutes: a.readingMinutes,
        tags: a.tags,
        excerpt: excerpt && { lang: excerpt.lang, runs: await highlightExcerpt(excerpt) },
      };
    }),
  );

  const listJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'Blog',
    name: 'GoSQLX Blog',
    url: `${SITE_URL}/blog/`,
    blogPost: articles.map((a) => ({
      '@type': 'BlogPosting',
      headline: a.title,
      url: `${SITE_URL}${articleHref(a.slug)}`,
      datePublished: `${a.date}T00:00:00Z`,
    })),
  };

  return (
    <>
      <JsonLd data={listJsonLd} />
      <div className="home-width pt-12 sm:pt-16">
        <header className="leaves grid gap-x-12 gap-y-4 lg:grid-cols-2 lg:items-end xl:gap-x-16">
          <h1 className="text-display font-bold text-fg" style={{ letterSpacing: '-0.035em' }}>
            Blog
          </h1>
          <div>
            <p className="max-w-xl text-base text-fg-muted text-pretty sm:text-lg">
              Deep dives into how GoSQLX parses SQL, how we measure it, and how to put it to work.
            </p>
            <p className="mt-3 text-sm text-fg-subtle">
              Looking for release notes? See the{' '}
              <Link href="/changelog/" className="text-accent underline decoration-accent/50 underline-offset-2 hover:decoration-accent">
                changelog
              </Link>
              . Subscribe with{' '}
              <a href="/blog/rss.xml" className="text-accent underline decoration-accent/50 underline-offset-2 hover:decoration-accent">
                RSS
              </a>
              .
            </p>
          </div>
        </header>

        {items.length > 0 && <ArticleBrowser items={items} />}
      </div>
    </>
  );
}
