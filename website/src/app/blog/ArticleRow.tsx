import Link from 'next/link';

export interface ArticleRowProps {
  href: string;
  title: string;
  description: string;
  /** ISO date (YYYY-MM-DD) and the same date as readers see it. */
  date: string;
  dateLabel: string;
  readingMinutes: number;
  tags?: string[];
  heading: 'h2' | 'h3';
}

/** One post in a list: the whole row is the link. */
export function ArticleRow({ href, title, description, date, dateLabel, readingMinutes, tags, heading: Heading }: ArticleRowProps) {
  return (
    <Link href={href} className="group block py-6">
      <Heading className="flex items-baseline justify-between gap-4 text-lg font-semibold text-fg sm:text-xl">
        <span className="text-balance">{title}</span>
        <span
          aria-hidden="true"
          className="text-fg-subtle transition-[translate,color] duration-200 group-hover:translate-x-1 group-hover:text-fg"
        >
          →
        </span>
      </Heading>
      <p className="mt-2 max-w-2xl text-fg-muted text-pretty">{description}</p>
      <p className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-sm text-fg-subtle">
        <time dateTime={date}>{dateLabel}</time>
        <span>{readingMinutes} min read</span>
        {tags && tags.length > 0 && <span>{tags.join(', ')}</span>}
      </p>
    </Link>
  );
}
