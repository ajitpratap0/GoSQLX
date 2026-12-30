'use client';

import { useState, type ComponentProps } from 'react';
import Link from 'next/link';

/**
 * Link to a release page that prefetches on intent (hover, focus or touch)
 * instead of when it scrolls into view. Release pages are large, and the
 * default would download many of them just for scrolling the list.
 */
export function ReleaseLink(props: Omit<ComponentProps<typeof Link>, 'prefetch' | 'onPointerEnter' | 'onFocus' | 'onTouchStart'>) {
  const [intent, setIntent] = useState(false);
  const arm = () => {
    setIntent(true);
  };
  return (
    <Link {...props} prefetch={intent ? null : false} onPointerEnter={arm} onFocus={arm} onTouchStart={arm} />
  );
}
