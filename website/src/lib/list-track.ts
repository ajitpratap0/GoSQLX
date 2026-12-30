/** Where the rows of a list lie, and how far the page scrolls while a reading line crosses them. Pixels. */
export interface Track {
  /** Bottom edge of each row, from the top of the list. */
  bottoms: number[];
  /** Page scroll at which the reading line reaches the end of the list. */
  travel: number;
  /** The page's full scroll distance, at least `travel`. */
  maxScroll: number;
}

const height = ({ bottoms }: Track) => bottoms.at(-1) ?? 0;

/** The row under the reading line when the page is scrolled to `y`. */
export function rowAt(track: Track, y: number): number {
  const progress = track.travel > 0 ? Math.min(1, Math.max(0, y / track.travel)) : 0;
  const at = track.bottoms.findIndex((bottom) => bottom > progress * height(track));
  return at < 0 ? Math.max(0, track.bottoms.length - 1) : at;
}

/** Part of a row's scroll distance in which the mark glides out of it. In the rest it stays on the row. */
const GLIDE = 0.35;

/**
 * Keyframes that carry a mark down the list as the page scrolls, with offsets
 * over the whole page. The mark is halfway between two rows when `rowAt` changes.
 */
export function markPath(track: Track): { offset: number; transform: string; easing: string }[] {
  const { bottoms, travel, maxScroll } = track;
  const at = (y: number, top: number) => ({ offset: y / maxScroll, transform: `translateY(${top}px)`, easing: 'ease-in-out' });
  const scrollOf = (y: number) => (y / height(track)) * travel;
  const tops = [0, ...bottoms];
  const path = [at(0, 0)];
  for (let row = 1; row < bottoms.length; row++) {
    const edge = scrollOf(tops[row]);
    const glide = GLIDE * scrollOf(Math.min(tops[row] - tops[row - 1], tops[row + 1] - tops[row]));
    path.push(at(edge - glide, tops[row - 1]), at(edge + glide, tops[row]));
  }
  path.push(at(maxScroll, tops[bottoms.length - 1]));
  return path;
}
