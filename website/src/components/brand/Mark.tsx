import MARK from './mark.json';

interface MarkProps {
  /** Rendered width and height in px. Prefer multiples of 16; minimum 16. */
  size?: number;
  className?: string;
  /** Accessible name. When omitted the mark is decorative (aria-hidden). */
  title?: string;
}

/**
 * GoSQLX monogram: an open "G" ring with a query-cursor bar.
 * Flat and single-colour; inherits the surrounding text colour via currentColor.
 * Geometry lives in ./mark.json, shared with the OG renderer and scripts/gen-brand-assets.mjs.
 */
export function Mark({ size = 32, className, title }: MarkProps) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox={`0 0 ${MARK.viewBox} ${MARK.viewBox}`}
      width={size}
      height={size}
      fill="currentColor"
      className={className}
      {...(title ? { role: 'img', 'aria-label': title } : { 'aria-hidden': true, focusable: false })}
    >
      {title ? <title>{title}</title> : null}
      <path d={MARK.ring.d} fill="none" stroke="currentColor" strokeWidth={MARK.ring.strokeWidth} />
      {MARK.fills.map((d) => (
        <path key={d} d={d} />
      ))}
    </svg>
  );
}
