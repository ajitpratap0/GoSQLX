import { Metadata } from 'next';
import { pageMeta } from '@/lib/seo';
import Link from 'next/link';
import { notFound } from 'next/navigation';
import { renderMarkdown } from '@/lib/markdown';
import { JsonLd } from '@/components/JsonLd';
import { blogPostHref, getAllPosts, getPostBySlug, getPostSlugs } from '@/lib/blog';
import { docRouteForRepoPath } from '@/lib/docs';
import {
  remarkChangelogHeadings,
  remarkChangelogRepoLinks,
  remarkCollectHeadings,
  remarkGithubIssueRefs,
  remarkScrollReveal,
  type CollectedHeading,
} from '@/lib/remark-changelog';
import { countChanges, releaseName } from '@/lib/releases';
import { Toc } from '@/components/docs/Toc';
import { formatReleaseDate } from '../format-date';
import { ReleaseCounts } from '../ReleaseCounts';
import { ReleaseLink } from '../ReleaseLink';

interface Props {
  params: Promise<{ slug: string }>;
}

export async function generateStaticParams() {
  return getPostSlugs().map((slug) => ({ slug }));
}

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { slug } = await params;
  const post = getPostBySlug(slug);
  if (!post) return {};

  return pageMeta({
    title: `GoSQLX v${post.version} Changelog`,
    absolute: true,
    description: post.description,
    path: `/changelog/${slug}/`,
    type: 'article',
    openGraph: {
      publishedTime: post.date ? `${post.date}T00:00:00Z` : undefined,
    },
  });
}

export default async function BlogPostPage({ params }: Props) {
  const { slug } = await params;
  const post = getPostBySlug(slug);
  if (!post) notFound();

  // Release pages link repo files at the release tag; a version-less post falls back to main.
  const ref = /^\d+\.\d+\.\d+/.test(post.version) ? `v${post.version}` : undefined;
  const headings: CollectedHeading[] = [];
  const content = await renderMarkdown(post.content, [
    remarkChangelogHeadings,
    [remarkCollectHeadings, headings],
    remarkGithubIssueRefs,
    [remarkChangelogRepoLinks, { ref, resolveDocRoute: docRouteForRepoPath }],
    remarkScrollReveal,
  ]);

  // Find prev/next posts for navigation
  const allPosts = getAllPosts();
  const currentIndex = allPosts.findIndex((p) => p.slug === slug);
  const prevPost = currentIndex < allPosts.length - 1 ? allPosts[currentIndex + 1] : null;
  const nextPost = currentIndex > 0 ? allPosts[currentIndex - 1] : null;

  const name = releaseName(post.title);

  const jsonLd = {
    '@context': 'https://schema.org',
    '@type': 'TechArticle',
    headline: post.title,
    description: post.description,
    datePublished: post.date ? `${post.date}T00:00:00Z` : undefined,
    dateModified: post.updated ? `${post.updated}T00:00:00Z` : undefined,
    url: `https://gosqlx.dev/changelog/${slug}/`,
    author: {
      '@type': 'Organization',
      name: 'GoSQLX',
      url: 'https://gosqlx.dev',
    },
    publisher: {
      '@type': 'Organization',
      name: 'GoSQLX',
      url: 'https://gosqlx.dev',
      logo: {
        '@type': 'ImageObject',
        url: 'https://gosqlx.dev/icons/icon-512.png',
        width: 512,
        height: 512,
      },
    },
    image: {
      '@type': 'ImageObject',
      url: `https://gosqlx.dev/changelog/${slug}/opengraph-image`,
      width: 1200,
      height: 630,
    },
    mainEntityOfPage: {
      '@type': 'WebPage',
      '@id': `https://gosqlx.dev/changelog/${slug}/`,
    },
  };

  const breadcrumbJsonLd = {
    '@context': 'https://schema.org',
    '@type': 'BreadcrumbList',
    itemListElement: [
      { '@type': 'ListItem', position: 1, name: 'Home', item: 'https://gosqlx.dev/' },
      { '@type': 'ListItem', position: 2, name: 'Changelog', item: 'https://gosqlx.dev/changelog/' },
      { '@type': 'ListItem', position: 3, name: post.title, item: `https://gosqlx.dev/changelog/${slug}/` },
    ],
  };

  return (
    <>
      <JsonLd data={[jsonLd, breadcrumbJsonLd]} />
      <div aria-hidden="true" className="read-line fixed inset-x-0 top-16 z-40" />
      <div className="home-width pt-10 sm:pt-14">
        <Link
          href="/changelog"
          className="inline-flex min-h-11 items-center gap-1.5 text-sm text-fg-muted transition-colors hover:text-fg"
        >
          <span aria-hidden="true">←</span>
          All releases
        </Link>

        <header className="leaves mt-4 mb-8 max-w-3xl border-b border-border pb-8">
          <h1 className="text-3xl font-bold text-balance sm:text-4xl">
            <span className="stat-number font-semibold">v{post.version}</span>
            {name && <span className="mt-2 block">{name}</span>}
          </h1>
          <div className="mt-4 flex flex-wrap items-baseline gap-x-6 gap-y-2">
            {post.date && (
              <time className="text-sm text-fg-muted" dateTime={post.date}>
                {formatReleaseDate(post.date, 'long')}
              </time>
            )}
            <ReleaseCounts changes={countChanges(post.content)} />
          </div>
        </header>

        <div className="xl:grid xl:grid-cols-[minmax(0,48rem)_16rem] xl:justify-between xl:gap-16">
        <article className="min-w-0 max-w-3xl">
        <Toc headings={headings} variant="collapsible" />

        {/* Content */}
        <div className="prose prose-invert prose-dark max-w-none break-words prose-headings:font-semibold prose-a:text-accent prose-a:underline prose-a:decoration-accent/50 prose-a:underline-offset-2 prose-a:hover:decoration-accent prose-hr:border-border [&_table]:block [&_table]:max-w-full [&_table]:overflow-x-auto [&_table]:overscroll-x-contain [&_pre]:overscroll-x-contain">
          {content}
        </div>

        {/* Social share */}
        {(() => {
          const postUrl = `https://gosqlx.dev/changelog/${slug}/`;
          const shareText = encodeURIComponent(`${post.title} — GoSQLX`);
          const shareUrl = encodeURIComponent(postUrl);
          return (
            <div className="reveal mt-12 pt-8 border-t border-border flex items-center gap-3">
              <span className="text-sm text-fg-subtle">Share:</span>
              <a
                href={`https://x.com/intent/tweet?text=${shareText}&url=${shareUrl}`}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex min-h-11 items-center gap-1.5 text-xs text-fg-muted hover:text-fg border border-border-strong rounded px-2.5 py-1.5 transition-colors"
              >
                <svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" aria-label="X (Twitter)"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-4.714-6.231-5.401 6.231H2.748l7.73-8.835L1.254 2.25H8.08l4.253 5.622zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg>
                X / Twitter
              </a>
              <a
                href={`https://www.linkedin.com/sharing/share-offsite/?url=${shareUrl}`}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex min-h-11 items-center gap-1.5 text-xs text-fg-muted hover:text-fg border border-border-strong rounded px-2.5 py-1.5 transition-colors"
              >
                <svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" aria-label="LinkedIn"><path d="M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433a2.062 2.062 0 0 1-2.063-2.065 2.064 2.064 0 1 1 2.063 2.065zm1.782 13.019H3.555V9h3.564v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2 0 22.222 0h.003z"/></svg>
                LinkedIn
              </a>
              <a
                href={`https://news.ycombinator.com/submitlink?u=${shareUrl}&t=${shareText}`}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex min-h-11 items-center gap-1.5 text-xs text-fg-muted hover:text-fg border border-border-strong rounded px-2.5 py-1.5 transition-colors"
              >
                <svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" aria-label="Hacker News"><path d="M0 24V0h24v24H0zM6.951 5.896l4.112 7.708v5.064h1.583v-4.972l4.148-7.799h-1.749l-2.457 4.875c-.372.745-.688 1.434-.688 1.434s-.297-.708-.651-1.434L8.831 5.896H6.95z"/></svg>
                HN
              </a>
            </div>
          );
        })()}

        {/* Navigation */}
        <nav aria-label="Other releases" className="reveal mt-12 pt-8 border-t border-border flex justify-between gap-4">
          {prevPost ? (
            <ReleaseLink
              href={blogPostHref(prevPost.slug)}
              className="group flex flex-col text-sm"
            >
              <span className="text-fg-subtle mb-1">Older</span>
              <span className="text-fg-muted group-hover:text-fg transition-colors">
                {prevPost.title}
              </span>
            </ReleaseLink>
          ) : (
            <div />
          )}
          {nextPost ? (
            <ReleaseLink
              href={blogPostHref(nextPost.slug)}
              className="group flex flex-col text-sm text-right ml-auto"
            >
              <span className="text-fg-subtle mb-1">Newer</span>
              <span className="text-fg-muted group-hover:text-fg transition-colors">
                {nextPost.title}
              </span>
            </ReleaseLink>
          ) : (
            <div />
          )}
        </nav>
        </article>
        <div className="hidden xl:block">
          <Toc headings={headings} />
        </div>
        </div>
      </div>
    </>
  );
}
