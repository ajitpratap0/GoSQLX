/** `2026-12-25` -> `Dec 25, 2026`. Formatted in UTC so every time zone shows the release date. */
export function formatReleaseDate(date: string, month: 'short' | 'long' = 'short'): string {
  const d = new Date(`${date}T00:00:00Z`);
  if (Number.isNaN(d.getTime())) return date;
  return d.toLocaleDateString('en-US', { year: 'numeric', month, day: 'numeric', timeZone: 'UTC' });
}
