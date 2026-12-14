import type { NextConfig } from 'next';
import withBundleAnalyzer from '@next/bundle-analyzer';
import { withSentryConfig } from '@sentry/nextjs';
import { docsRedirects } from './src/lib/docs-redirects';

const withAnalyzer = withBundleAnalyzer({
  enabled: process.env.ANALYZE === 'true',
});

const nextConfig: NextConfig = {
  trailingSlash: true,
  images: {
    remotePatterns: [
      { protocol: 'https', hostname: 'img.shields.io' },
    ],
  },
  async headers() {
    return [
      {
        // Fixed, unversioned URLs: always revalidate (ETag makes it a cheap 304) so a
        // new deploy's gosqlx.wasm and its matching wasm_exec.js are never pinned stale.
        source: '/wasm/:path*',
        headers: [
          {
            key: 'Cache-Control',
            value: 'public, max-age=0, must-revalidate',
          },
        ],
      },
      {
        // Start the playground WASM download with the /playground/ document, before
        // JS hydration. An HTTP Link header, not a <link rel="preload"> in the page:
        // React sends a rendered preload as a hint in the route's RSC payload, so
        // every page that prefetches /playground/ (the header nav link) would download
        // the 3.6 MB binary too. RSC requests (prefetch and client navigation) carry
        // the RSC header and get no Link header; WasmLoader fetches the binary on mount.
        source: '/playground/',
        missing: [{ type: 'header', key: 'rsc' }],
        headers: [
          {
            key: 'Link',
            value: '</wasm/gosqlx.wasm>; rel=preload; as=fetch; crossorigin=anonymous',
          },
        ],
      },
      {
        source: '/(.*)',
        headers: [
          {
            key: 'Content-Security-Policy',
            value: "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' https://va.vercel-scripts.com; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' https://img.shields.io https://goreportcard.com https://*.shields.io data:; connect-src 'self' https://*.sentry.io https://vitals.vercel-insights.com https://va.vercel-scripts.com; worker-src 'self' blob:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
          },
          {
            key: 'Strict-Transport-Security',
            value: 'max-age=31536000; includeSubDomains; preload',
          },
          {
            key: 'Permissions-Policy',
            value: 'camera=(), microphone=(), geolocation=(), interest-cohort=()',
          },
          {
            key: 'X-Frame-Options',
            value: 'DENY',
          },
          {
            key: 'X-Content-Type-Options',
            value: 'nosniff',
          },
          {
            key: 'Referrer-Policy',
            value: 'strict-origin-when-cross-origin',
          },
        ],
      },
    ];
  },
  async rewrites() {
    // Raw-markdown alternates: /docs/<slug>.md and /blog/<slug>.md are served by the
    // /md/docs and /md/blog route handlers.
    // Paths with an extension are exempt from the trailing-slash redirect.
    return {
      beforeFiles: [
        { source: '/docs/:slug*.md', destination: '/md/docs/:slug*' },
        { source: '/blog/:slug.md', destination: '/md/blog/:slug' },
      ],
      afterFiles: [],
      fallback: [],
    };
  },
  async redirects() {
    return [
      // /blog/ used to hold release notes only; those moved to /changelog/ and /blog/
      // now serves articles. Only release-note URLs (v1-14-0 shape) and the old feed
      // redirect. Single hop, trailing slashes kept. Article slugs never use this
      // shape (enforced in src/lib/articles.ts).
      { source: '/blog/feed.xml', destination: '/changelog/feed.xml', permanent: true },
      { source: '/blog/:slug(v\\d+-\\d+-\\d+)', destination: '/changelog/:slug/', permanent: true },
      // Moved docs pages (IA restructure and legacy file-name URLs). Single hop, trailing slashes kept.
      ...docsRedirects(),
    ];
  },
};

export default withSentryConfig(
  withAnalyzer(nextConfig),
  {
    org: process.env.SENTRY_ORG,
    project: process.env.SENTRY_PROJECT,
    authToken: process.env.SENTRY_AUTH_TOKEN,
    widenClientFileUpload: true,
    tunnelRoute: '/monitoring',
    silent: !process.env.CI,
    // Tree-shaking disabled — using Turbopack which doesn't support webpack tree-shaking
  }
);
