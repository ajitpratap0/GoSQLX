import Link from 'next/link';

interface AdjacentDoc {
  slug: string;
  title: string;
  category: string;
}

function Direction({ doc, dir }: { doc: AdjacentDoc; dir: 'prev' | 'next' }) {
  const next = dir === 'next';
  return (
    <Link
      href={`/docs/${doc.slug}/`}
      rel={dir}
      data-dir={dir}
      className={`docs-step ${next ? 'items-end text-right sm:col-start-2' : ''}`}
    >
      <span className="text-sm text-fg-muted">
        {next ? 'Next' : 'Previous'} in {doc.category}
      </span>
      <span className="docs-step-title text-lg font-semibold text-fg">{doc.title}</span>
    </Link>
  );
}

export function DocNavigation({ prev, next }: { prev: AdjacentDoc | null; next: AdjacentDoc | null }) {
  return (
    <nav aria-label="Previous and next page" className="reveal mt-16 grid border-t border-border sm:grid-cols-2">
      {prev && <Direction doc={prev} dir="prev" />}
      {next && <Direction doc={next} dir="next" />}
    </nav>
  );
}
