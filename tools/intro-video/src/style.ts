// The site's dark theme (website/src/app/globals.css).
export const COLORS = {
  bg: '#0A0A0F',
  panel: '#16161F',
  line: '#33333F',
  fg: '#F0F0F5',
  muted: '#A1A1B5',
  brand: '#22C55E',
  accent: '#818CF8',
  warm: '#FB923C',
  ok: '#4ADE80',
  cyan: '#22D3EE',
} as const;

export const SANS = 'Inter';
export const MONO = 'JetBrains Mono';
export const FONTS = [`400 20px "${SANS}"`, `600 20px "${SANS}"`, `400 20px "${MONO}"`];

/** JetBrains Mono: every character is 0.6 em wide. */
export const charWidth = (size: number) => size * 0.6;

const BY_CLASS: Record<string, string> = {
  'text-fg': COLORS.fg,
  'text-fg-muted': COLORS.fg,
  'text-fg-subtle': COLORS.muted,
  'text-ok': COLORS.ok,
  'text-brand': COLORS.ok,
  'text-cyan': COLORS.cyan,
  'text-accent': COLORS.accent,
  'text-accent-warm': COLORS.warm,
};

/** Colour of a segment from the website's highlighters. */
export const colorOf = (cls: string) => BY_CLASS[cls] ?? COLORS.fg;
