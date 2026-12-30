/**
 * What the changelog index knows about each release: counts per kind of change
 * and the filters over them.
 *
 * Kept free of Node-only and path-alias imports so client components can use it
 * and `node --test` can load it directly (see scripts/changelog.test.mjs).
 */

/** Kinds of change a reader filters by, in the order they are shown. */
export const CHANGE_KINDS = ['breaking', 'behavior', 'added', 'performance', 'fixed', 'security'] as const;
export type ChangeKind = (typeof CHANGE_KINDS)[number];
export type ChangeCounts = Partial<Record<ChangeKind, number>>;

export interface ReleaseSummary {
  slug: string;
  version: string;
  date: string;
  /** Release title without its version prefix; empty for releases that have none. */
  name: string;
  /** One or two sentences; empty when it would only repeat the name. */
  summary: string;
  changes: ChangeCounts;
}

/** Section headings vary across the file's history; anything else is not counted. */
const SECTION_KINDS: [RegExp, ChangeKind][] = [
  [/^breaking changes\b/i, 'breaking'],
  [/^behaviou?r changes\b/i, 'behavior'],
  [/^(added|new features|features)\b/i, 'added'],
  [/^performance$/i, 'performance'],
  [/^(fixed|bug fixes)\b/i, 'fixed'],
  [/^security$/i, 'security'],
];

/** Counts the top-level list items under each `###` section of a release. */
export function countChanges(body: string): ChangeCounts {
  const counts: ChangeCounts = {};
  let kind: ChangeKind | undefined;
  let inFence = false;
  for (const line of body.split('\n')) {
    if (/^\s*(```|~~~)/.test(line)) inFence = !inFence;
    if (inFence) continue;
    const heading = /^### (.+?)\s*$/.exec(line);
    if (heading) kind = SECTION_KINDS.find(([re]) => re.test(heading[1]))?.[1];
    else if (kind && /^[-*] \S/.test(line)) counts[kind] = (counts[kind] ?? 0) + 1;
  }
  return counts;
}

/** `v1.18.2 — SQL Server Fixes` -> `SQL Server Fixes`; a title that is only the version -> ``. */
export function releaseName(title: string): string {
  return title.replace(/^v\d+\.\d+\.\d+\s*(?:—\s*)?/, '');
}

export interface ReleaseFilter {
  /** Slug of the release the reader is on: keep only newer ones. */
  since?: string;
  /** Keep only releases with at least one change of this kind. */
  kind?: ChangeKind;
}

/** Reads the filter from a query string, ignoring values this changelog does not have. */
export function parseFilter(search: string, releases: ReleaseSummary[]): ReleaseFilter {
  const params = new URLSearchParams(search);
  const since = params.get('since');
  const kind = params.get('changes');
  return {
    since: releases.some((r) => r.slug === since) ? (since as string) : undefined,
    kind: CHANGE_KINDS.find((k) => k === kind),
  };
}

export function filterQuery({ since, kind }: ReleaseFilter): string {
  const params = new URLSearchParams();
  if (since) params.set('since', since);
  if (kind) params.set('changes', kind);
  const query = params.toString();
  return query && `?${query}`;
}

/** `releases` is newest first, so everything before `since` is newer than it. */
export function newerThan(releases: ReleaseSummary[], since?: string): ReleaseSummary[] {
  const at = releases.findIndex((r) => r.slug === since);
  return at === -1 ? releases : releases.slice(0, at);
}

/** Groups releases by calendar year, keeping their order. */
export function groupByYear(releases: ReleaseSummary[]): { year: string; releases: ReleaseSummary[] }[] {
  const groups: { year: string; releases: ReleaseSummary[] }[] = [];
  for (const release of releases) {
    const year = release.date.slice(0, 4);
    const last = groups.at(-1);
    if (last?.year === year) last.releases.push(release);
    else groups.push({ year, releases: [release] });
  }
  return groups;
}
