interface Tagged {
  slug: string;
  tags: string[];
}

/**
 * Every other article, most related first; ties keep the order of `articles`.
 * A shared tag counts for more the fewer articles carry it, so a tag that is on
 * nearly all of them ("go") relates nothing by itself.
 */
export function rankRelated<T extends Tagged>(articles: T[], slug: string): T[] {
  const own = new Set(articles.find((a) => a.slug === slug)?.tags);
  const uses = new Map<string, number>();
  for (const tag of articles.flatMap((a) => a.tags)) uses.set(tag, (uses.get(tag) ?? 0) + 1);
  return articles
    .filter((a) => a.slug !== slug)
    .map((article) => ({
      article,
      score: article.tags.reduce((sum, tag) => sum + (own.has(tag) ? 1 / (uses.get(tag) ?? 1) : 0), 0),
    }))
    .sort((a, b) => b.score - a.score)
    .map(({ article }) => article);
}
