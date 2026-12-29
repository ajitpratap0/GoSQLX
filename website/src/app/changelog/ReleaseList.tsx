'use client';

import { useRef, useSyncExternalStore, type Dispatch } from 'react';
import { useMoveOnChange } from '@/components/ui/useMoveOnChange';
import { blogPostHref } from '@/lib/blog-slug';
import {
  CHANGE_KINDS,
  filterQuery,
  groupByYear,
  newerThan,
  parseFilter,
  type ChangeKind,
  type ReleaseFilter,
  type ReleaseSummary,
} from '@/lib/releases';
import { formatReleaseDate } from './format-date';
import { ReleaseCounts } from './ReleaseCounts';
import { ReleaseLink } from './ReleaseLink';
import { ReadingMark } from './ReadingMark';

const KIND_LABELS: Record<ChangeKind, string> = {
  breaking: 'Breaking changes',
  behavior: 'Behavior changes',
  added: 'Additions',
  performance: 'Performance',
  fixed: 'Fixes',
  security: 'Security',
};

/** The same kinds inside the result sentence. */
const KIND_NOUNS: Record<ChangeKind, string> = {
  breaking: 'breaking changes',
  behavior: 'behavior changes',
  added: 'additions',
  performance: 'performance changes',
  fixed: 'fixes',
  security: 'security changes',
};

const FILTER_EVENT = 'changelog-filter';

function subscribe(onChange: () => void) {
  window.addEventListener('popstate', onChange);
  window.addEventListener(FILTER_EVENT, onChange);
  return () => {
    window.removeEventListener('popstate', onChange);
    window.removeEventListener(FILTER_EVENT, onChange);
  };
}

/**
 * The filter lives in the URL, so it can be shared and survives Back from a
 * release page. The page is prerendered without it, so a shared link shows the
 * full list until hydration.
 */
function useFilter(releases: ReleaseSummary[]): [ReleaseFilter, Dispatch<ReleaseFilter>] {
  const search = useSyncExternalStore(subscribe, () => window.location.search, () => '');
  const setFilter = (next: ReleaseFilter) => {
    window.history.replaceState(null, '', window.location.pathname + filterQuery(next));
    window.dispatchEvent(new Event(FILTER_EVENT));
  };
  return [parseFilter(search, releases), setFilter];
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** One sentence that answers the filter, also announced to screen readers. */
function describeResult(releases: ReleaseSummary[], shown: ReleaseSummary[], { since, kind }: ReleaseFilter): string {
  const from = releases.find((r) => r.slug === since);
  const newer = newerThan(releases, since);
  if (from && newer.length === 0) return `v${from.version} is the latest release.`;
  const scope = from ? ` newer than v${from.version}` : '';
  if (kind) {
    const verb = shown.length === 1 ? 'lists' : 'list';
    return `${shown.length} of ${plural(newer.length, 'release', 'releases')}${scope} ${verb} ${KIND_NOUNS[kind]}.`;
  }
  const breaking = newer.filter((r) => r.changes.breaking).length;
  const upgrade = from ? `, ${breaking || 'none'} with breaking changes` : '';
  return `${plural(newer.length, 'release', 'releases')}${scope}${upgrade}.`;
}

export function ReleaseList({ releases }: { releases: ReleaseSummary[] }) {
  const [filter, setFilter] = useFilter(releases);
  const shown = newerThan(releases, filter.since).filter((r) => !filter.kind || r.changes[filter.kind]);
  const groups = groupByYear(shown);
  const filtered = Boolean(filter.since || filter.kind);
  const result = describeResult(releases, shown, filter);

  const listRef = useRef<HTMLDivElement>(null);
  const version = filterQuery(filter);
  useMoveOnChange(listRef, version);

  return (
    <div className="grid grid-cols-1 gap-10 lg:grid-cols-[15rem_minmax(0,1fr)] lg:gap-16">
      <div className="min-w-0 lg:sticky lg:top-28 lg:self-start">
        <div className="leaves flex flex-col gap-6">
          <div>
            <label htmlFor="since" className="block text-sm font-medium text-fg lg:leading-7">
              Version you use
            </label>
            <select
              id="since"
              value={filter.since ?? ''}
              onChange={(e) => {
                setFilter({ ...filter, since: e.target.value || undefined });
              }}
              className="mt-2 min-h-11 w-full rounded-lg border border-border-strong bg-bg-raised px-3 text-sm text-fg"
            >
              <option value="">Show every release</option>
              {releases.map((r) => (
                <option key={r.slug} value={r.slug}>
                  v{r.version}
                </option>
              ))}
            </select>
          </div>

          <div role="group" aria-labelledby="changes-label">
            <p id="changes-label" className="text-sm font-medium text-fg">
              Releases with
            </p>
            {/* One swipeable row on phones, so the list starts on the first screen. */}
            <div className="-mx-4 mt-2 flex gap-2 overflow-x-auto overscroll-x-contain px-4 py-1 lg:mx-0 lg:flex-wrap lg:overflow-visible lg:px-0">
              {CHANGE_KINDS.map((kind) => {
                const on = filter.kind === kind;
                return (
                  <button
                    key={kind}
                    type="button"
                    aria-pressed={on}
                    onClick={() => {
                      setFilter({ ...filter, kind: on ? undefined : kind });
                    }}
                    className={`pressable min-h-11 shrink-0 rounded-lg border px-3 text-sm lg:min-h-9 ${
                      on
                        ? 'border-fg bg-fg text-bg'
                        : 'border-border-strong text-fg-muted hover:bg-fg/[0.06] hover:text-fg'
                    }`}
                  >
                    {KIND_LABELS[kind]}
                  </button>
                );
              })}
            </div>
          </div>

          {/* The negative margin takes back the height that the Clear button needs. */}
          <div className="-my-3 flex min-h-11 flex-wrap items-center gap-x-4 text-sm">
            <p role="status" className="text-fg-muted">
              <span key={result} className={filtered ? 'swap-in block' : 'block'}>
                {result}
              </span>
            </p>
            {filtered && (
              <button
                type="button"
                onClick={() => {
                  setFilter({});
                }}
                className="min-h-11 text-accent underline decoration-accent/50 underline-offset-2 hover:decoration-accent"
              >
                Clear filters
              </button>
            )}
          </div>
        </div>
      </div>

      <div className="relative min-w-0">
        <ReadingMark listRef={listRef} version={version} />
        <div ref={listRef} className="relative">
          {groups.map((group, index) => (
            <section key={group.year} aria-labelledby={`y${group.year}`} className="mb-12 last:mb-0">
              <h2 id={`y${group.year}`} data-move={group.year} className="text-xl font-bold text-fg">
                <span className={`${index ? 'reveal' : 'leaves'} block border-b border-border pb-3`}>{group.year}</span>
              </h2>
              <ol>
                {group.releases.map((release) => (
                  <li key={release.slug} data-move={release.slug} data-row="">
                    {/* The rule rises with its row, so the gap above it stays the same.
                        The first row is on screen when the page opens. */}
                    <div className={`${release === shown[0] ? 'leaves' : 'reveal'} border-b border-border`}>
                      <ReleaseRow release={release} latest={release === releases[0]} />
                    </div>
                  </li>
                ))}
              </ol>
            </section>
          ))}
        </div>
      </div>
    </div>
  );
}

function ReleaseRow({ release, latest }: { release: ReleaseSummary; latest: boolean }) {
  const { slug, version, date, name, summary, changes } = release;
  return (
    <ReleaseLink
      href={blogPostHref(slug)}
      className="row-link grid grid-cols-[1fr_1.25rem] gap-x-4 gap-y-2 py-6 sm:grid-cols-[8rem_1fr_1.25rem]"
    >
      <div className="flex items-baseline gap-3 sm:flex-col sm:gap-1">
        <span className="stat-number text-base font-semibold text-fg">v{version}</span>
        <time dateTime={date} className="text-sm text-fg-subtle">
          {formatReleaseDate(date)}
        </time>
        {latest && <span className="text-sm font-medium text-brand">Latest</span>}
      </div>
      <div className="col-start-1 min-w-0 sm:col-start-2">
        {/* The oldest releases have no name, so their summary is the heading. */}
        <h3 className="text-lg font-semibold text-fg text-pretty">{name || summary}</h3>
        {name && summary && (
          <p className="mt-1 max-w-[65ch] text-sm leading-6 text-fg-muted text-pretty">{summary}</p>
        )}
        <ReleaseCounts changes={changes} className="mt-3" />
      </div>
      <span
        aria-hidden="true"
        className="row-arrow col-start-2 row-start-1 text-fg-subtle sm:col-start-3"
      >
        →
      </span>
    </ReleaseLink>
  );
}
