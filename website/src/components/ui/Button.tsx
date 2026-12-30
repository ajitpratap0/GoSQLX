import Link from 'next/link';

type ButtonProps = {
  variant?: 'primary' | 'ghost';
  href: string;
  children: React.ReactNode;
  className?: string;
  external?: boolean;
  'aria-label'?: string;
};

/** Link styled as a button. The press feedback is plain CSS, so it needs no client JavaScript. */
export function Button({ variant = 'primary', href, children, className = '', external, 'aria-label': ariaLabel }: ButtonProps) {
  const look = variant === 'primary'
    ? 'bg-brand text-brand-fg hover:bg-[color-mix(in_srgb,var(--brand)_88%,var(--fg))]'
    : 'bg-fg/[0.06] border border-fg/[0.1] text-fg hover:bg-fg/[0.1]';
  const cls = `pressable inline-flex min-h-11 items-center justify-center gap-2 px-5 py-2.5 rounded-lg font-medium text-sm ${look} ${className}`;

  if (external) {
    return (
      <a href={href} target="_blank" rel="noopener noreferrer" className={cls} aria-label={ariaLabel}>
        {children}
      </a>
    );
  }
  return (
    <Link href={href} className={cls} aria-label={ariaLabel}>
      {children}
    </Link>
  );
}
