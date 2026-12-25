import { MetadataRoute } from 'next';
import { DOCS_SIDEBAR } from '@/lib/constants';
import { getDocLastUpdated } from '@/lib/docs';
import { blogPostHref, getAllPosts } from '@/lib/blog';
import { articleHref, getAllArticles } from '@/lib/articles';
import { COMPETITOR_PAGES } from '@/app/compare/competitors';

export default function sitemap(): MetadataRoute.Sitemap {
  const baseUrl = 'https://gosqlx.dev';

  // Every URL ends in "/" because next.config.ts sets trailingSlash: true;
  // slash-less URLs would 308. Static pages have no reliable modified date, so omit it.
  const staticPages: MetadataRoute.Sitemap = [
    '/',
    '/playground/',
    '/docs/',
    '/blog/',
    '/changelog/',
    '/vscode/',
    '/benchmarks/',
    '/compare/',
    '/privacy/',
    '/terms/',
  ]
    .concat(COMPETITOR_PAGES.map((c) => `/compare/${c.slug}/`))
    .map((p) => ({ url: `${baseUrl}${p}` }));

  const docPages: MetadataRoute.Sitemap = DOCS_SIDEBAR.flatMap((category) =>
    category.items.map((item) => ({
      url: `${baseUrl}/docs/${item.slug}/`,
      lastModified: getDocLastUpdated(item.file),
    }))
  );

  const blogPages: MetadataRoute.Sitemap = getAllPosts().map((post) => ({
    url: `${baseUrl}${blogPostHref(post.slug)}/`,
    lastModified: post.date ? new Date(post.date + 'T00:00:00') : undefined,
  }));

  const articlePages: MetadataRoute.Sitemap = getAllArticles().map((a) => ({
    url: `${baseUrl}${articleHref(a.slug)}`,
    lastModified: new Date(`${a.updated}T00:00:00Z`),
  }));

  return [...staticPages, ...docPages, ...articlePages, ...blogPages];
}
