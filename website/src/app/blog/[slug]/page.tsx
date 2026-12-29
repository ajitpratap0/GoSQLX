import type { Metadata } from 'next';
import Link from 'next/link';
import { notFound } from 'next/navigation';
import { pageMeta } from '@/lib/seo';
import {
  articleHref,
  articleMarkdownPath,
  articleOgPath,
  articleUrl,
  getArticleBySlug,
  getArticleSlugs,
  getRelatedArticles,
} from '@/lib/articles';
import { SITE_URL } from '@/lib/site';
import { JsonLd } from '@/components/JsonLd';
import { Toc } from '@/components/docs/Toc';
import { FadeIn } from '@/components/ui/FadeIn';
import { extractHeadings } from '@/lib/docs';
import { renderMarkdown } from '@/lib/markdown';
import { ArticleRow } from '../ArticleRow';
import { formatArticleDate } from '../format-date';
import styles from '../blog.module.css';

interface Props {
  params: Promise<{ slug: string }>;
}

export const dynamicParams = false;

export function generateStaticParams() {
  return getArticleSlugs().map((slug) => ({ slug }));
}

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { slug } = await params;
  const article = getArticleBySlug(slug);
  if (!article) return {};

  const meta = pageMeta({
    title: article.metaTitle ?? article.title,
    description: article.description,
    path: articleHref(slug),
    type: 'article',
    openGraph: {
      publishedTime: `${article.date}T00:00:00Z`,
      modifiedTime: `${article.updated}T00:00:00Z`,
      tags: article.tags,
    },
    image: { url: articleOgPath(slug), alt: article.title },
  });
  return {
    ...meta,
    alternates: {
      ...meta.alternates,
      types: {
        ...meta.alternates?.types,
        'text/markdown': articleMarkdownPath(slug),
        'application/rss+xml': '/blog/rss.xml',
      },
    },
  };
}

export default async function ArticlePage({ params }: Props) {
  const { slug } = await params;
  const article = getArticleBySlug(slug);
  if (!article) notFound();

  const content = await renderMarkdown(article.content);

  const url = articleUrl(slug);
  const headings = extractHeadings(article.content);
  const related = getRelatedArticles(slug);

  const articleJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'Article',
    headline: article.title,
    description: article.description,
    datePublished: `${article.date}T00:00:00Z`,
    dateModified: `${article.updated}T00:00:00Z`,
    url,
    inLanguage: 'en',
    keywords: article.tags.join(', '),
    author: { '@type': 'Organization', name: 'GoSQLX', url: SITE_URL },
    publisher: {
      '@type': 'Organization',
      name: 'GoSQLX',
      url: SITE_URL,
      logo: { '@type': 'ImageObject', url: `${SITE_URL}/icons/icon-512.png`, width: 512, height: 512 },
    },
    image: { '@type': 'ImageObject', url: `${SITE_URL}${articleOgPath(slug)}`, width: 1200, height: 630 },
    mainEntityOfPage: { '@type': 'WebPage', '@id': url },
  };

  const breadcrumbJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'BreadcrumbList',
    itemListElement: [
      { '@type': 'ListItem', position: 1, name: 'Home', item: `${SITE_URL}/` },
      { '@type': 'ListItem', position: 2, name: 'Blog', item: `${SITE_URL}/blog/` },
      { '@type': 'ListItem', position: 3, name: article.title, item: url },
    ],
  };

  const shareText = encodeURIComponent(`${article.title} (GoSQLX)`);
  const shareUrl = encodeURIComponent(url);
  const shareLinks = [
    { label: 'X / Twitter', href: `https://x.com/intent/tweet?text=${shareText}&url=${shareUrl}` },
    { label: 'LinkedIn', href: `https://www.linkedin.com/sharing/share-offsite/?url=${shareUrl}` },
    { label: 'Hacker News', href: `https://news.ycombinator.com/submitlink?u=${shareUrl}&t=${shareText}` },
  ];

  return (
    <>
      <JsonLd data={[articleJsonLd, breadcrumbJsonLd]} />
      <div aria-hidden="true" className="read-line fixed inset-x-0 top-16 z-40" />
      <div className="home-width pb-24 pt-8 sm:pt-10">
        <nav aria-label="Breadcrumb" className="text-sm text-fg-muted">
          <Link href="/blog/" className="inline-flex min-h-11 items-center gap-1.5 transition-colors hover:text-fg">
            <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M10 4l-4 4 4 4" />
            </svg>
            All articles
          </Link>
        </nav>

        <article>
          <header className="mt-4 border-b border-border pb-10">
            <h1 className={`${styles.title} max-w-4xl font-bold text-balance`}>{article.title}</h1>
            <p className="mt-5 max-w-2xl text-lg text-fg-muted text-pretty">{article.description}</p>
            <div className="mt-6 flex flex-wrap items-center gap-x-5 gap-y-1 text-sm text-fg-subtle">
              <time dateTime={article.date}>{formatArticleDate(article.date)}</time>
              {article.updated !== article.date && (
                <span>
                  Updated <time dateTime={article.updated}>{formatArticleDate(article.updated)}</time>
                </span>
              )}
              <span>{article.readingMinutes} min read</span>
              {article.tags.length > 0 && <span>{article.tags.join(', ')}</span>}
            </div>
          </header>

          <div className="grid gap-x-16 pt-10 xl:grid-cols-[minmax(0,1fr)_16rem]">
            <div className="min-w-0">
              <Toc headings={headings} variant="collapsible" />
              <div
                className={`${styles.body} prose prose-invert prose-dark max-w-none prose-headings:font-semibold prose-a:text-accent prose-a:underline prose-a:decoration-accent/50 prose-a:underline-offset-2 prose-a:hover:decoration-accent prose-hr:border-border`}
              >
                {content}
              </div>

              <div className="mt-12 flex flex-wrap items-center gap-3">
                <span className="text-sm text-fg-subtle">Share:</span>
                {shareLinks.map((s) => (
                  <a
                    key={s.label}
                    href={s.href}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="pressable inline-flex min-h-11 items-center rounded-lg border border-border-strong px-4 text-sm text-fg-muted hover:text-fg"
                  >
                    {s.label}
                  </a>
                ))}
              </div>
            </div>

            <div className="hidden xl:block">
              <Toc headings={headings} />
            </div>
          </div>
        </article>

        {related.length > 0 && (
          <nav aria-labelledby="related-heading" className="mt-20 grid gap-x-16 gap-y-6 border-t border-border pt-12 lg:grid-cols-[18rem_1fr]">
            <h2 id="related-heading" className="text-h2 font-bold text-fg text-balance">
              Read next
            </h2>
            <ul className="border-t border-border lg:border-t-0">
              {related.map((a) => (
                <li key={a.slug} className="border-b border-border">
                  <FadeIn>
                    <ArticleRow
                      href={articleHref(a.slug)}
                      title={a.title}
                      description={a.description}
                      date={a.date}
                      dateLabel={formatArticleDate(a.date)}
                      readingMinutes={a.readingMinutes}
                      heading="h3"
                    />
                  </FadeIn>
                </li>
              ))}
            </ul>
          </nav>
        )}
      </div>
    </>
  );
}
