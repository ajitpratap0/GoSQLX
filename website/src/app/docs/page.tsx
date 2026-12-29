import type { Metadata } from 'next';
import { pageMeta } from '@/lib/seo';
import Link from 'next/link';
import { DOCS_SIDEBAR, docsCategoryAnchor } from '@/lib/constants';
import { DocsSearchTrigger } from '@/components/docs/DocsSearchTrigger';
import { DocsIndexNav } from '@/components/docs/DocsIndexNav';
import { Button } from '@/components/ui/Button';
import { HighlightedCode } from '@/components/ui/CodeBlock';
import { JsonLd } from '@/components/JsonLd';
import { pageJsonLd } from '@/lib/jsonld';
import './docs.css';

export const metadata: Metadata = pageMeta({
  title: 'Documentation',
  description:
    'GoSQLX documentation: task guides, integrations, per-package API reference, error codes, lint rules and dialect support to parse and analyze SQL in Go.',
  path: '/docs/',
});

const jsonLd = pageJsonLd({
  name: 'GoSQLX Documentation',
  description: metadata.description as string,
  path: '/docs/',
  crumbs: [{ name: 'Documentation', path: '/docs/' }],
});

const QUICK_START = `package main

import (
	"context"
	"fmt"
	"log"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

func main() {
	tree, err := gosqlx.ParseTree(context.Background(),
		"SELECT name FROM users WHERE id = 7")
	if err != nil {
		log.Fatal(err)
	}
	defer tree.Release()

	fmt.Println(tree.Tables(), tree.Columns())
	// [users] [id name]
}`;

const SECTIONS = DOCS_SIDEBAR.map((group) => ({
  ...group,
  id: docsCategoryAnchor(group.category),
  pages: group.items.filter((item) => !item.depth),
  packages: group.items.filter((item) => item.depth === 1),
}));

/** The first group is on screen when the page opens, so it doesn't rise: half risen would look broken. */
const travel = (index: number) => (index === 0 ? 'leaves' : 'reveal');

export default function DocsPage() {
  return (
    <>
      <JsonLd data={jsonLd} />
      <div className="home-width pt-10 sm:pt-12">
        <div className="grid gap-x-16 gap-y-10 lg:grid-cols-[1fr_1.1fr] lg:items-center">
          <div className="leaves">
            <h1 className="text-balance text-4xl font-bold sm:text-5xl">GoSQLX Documentation</h1>
            <p className="mt-4 max-w-xl text-pretty text-base text-fg-muted sm:text-lg">
              Everything you need to parse, analyze, lint, and transform SQL with Go.
            </p>
            <DocsSearchTrigger />
            <div className="mt-4 flex flex-wrap gap-3">
              <Button href="/docs/getting-started/">Get Started</Button>
              <Button href="/docs/reference/api/" variant="ghost">
                API Reference
              </Button>
            </div>
          </div>
          <div className="leaves min-w-0">
            <HighlightedCode code={QUICK_START} lang="go" label="Parse a query and list its tables and columns" />
          </div>
        </div>

        <div className="mt-10 grid gap-x-16 border-t border-border sm:mt-12 lg:grid-cols-[12rem_1fr]">
          <DocsIndexNav sections={SECTIONS.map(({ id, category }) => ({ id, label: category }))} />
          <div className="min-w-0">
            {SECTIONS.map((group, index) => (
              <section
                key={group.id}
                id={group.id}
                aria-labelledby={`${group.id}-heading`}
                className="border-b border-border py-10 last:border-b-0 last:pb-0 sm:py-12 sm:last:pb-0"
              >
                <div className={travel(index)}>
                  <h2 id={`${group.id}-heading`} className="text-2xl font-bold text-fg">
                    {group.category}
                  </h2>
                  <p className="mt-1 text-base text-fg-muted">{group.summary}</p>
                </div>
                <ul className="mt-5 grid gap-x-10 sm:mt-6 sm:grid-cols-2 sm:gap-y-6">
                  {group.pages.map((item) => (
                    <li key={item.slug} className={travel(index)}>
                      <Link href={`/docs/${item.slug}/`} className="docs-entry">
                        <span className="link-arrow font-semibold text-fg">{item.label}</span>
                        <span className="mt-1 hidden text-sm leading-6 text-fg-muted sm:block">
                          {item.description}
                        </span>
                      </Link>
                    </li>
                  ))}
                </ul>
                {group.packages.length > 0 && (
                  <>
                    <h3 className="reveal mt-8 text-base font-semibold text-fg">Packages</h3>
                    <ul className="reveal mt-3 flex flex-wrap gap-2">
                      {group.packages.map((item) => (
                        <li key={item.slug}>
                          <Link href={`/docs/${item.slug}/`} className="docs-package pressable">
                            {item.label.replace(/ package$/, '')}
                          </Link>
                        </li>
                      ))}
                    </ul>
                  </>
                )}
              </section>
            ))}
          </div>
        </div>
      </div>
    </>
  );
}
