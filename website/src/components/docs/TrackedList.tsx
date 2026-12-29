'use client';

import { useEffect, useImperativeHandle, useRef, type Dispatch, type ReactNode, type Ref } from 'react';
import './toc.css';

export interface TrackedListHandle {
  /**
   * Put the marker between two links: 2.5 is halfway from the third link to the fourth.
   * It counts every link in the list, so use it only where none of them can be hidden.
   */
  follow: Dispatch<number>;
}

/** Offset from `root`, ignoring transforms, so a row that is still gliding counts as arrived. */
function offsetIn(root: HTMLElement, el: HTMLElement): number {
  let top = 0;
  let box: Element | null = el;
  while (box instanceof HTMLElement && box !== root) {
    top += box.offsetTop;
    box = box.offsetParent;
  }
  return top;
}

/**
 * A list of links with one marker beside the current one. The marker is a single element
 * placed from the links' boxes, so it travels between them instead of blinking from one to
 * the next. By default it sits at the `a[aria-current]` link, and `current` must change
 * whenever that link does. A list that tracks scrolling drives it with `follow` instead.
 */
export function TrackedList({
  current,
  className = '',
  children,
  ref,
}: {
  current?: string;
  className?: string;
  children: ReactNode;
  ref?: Ref<TrackedListHandle>;
}) {
  const rootRef = useRef<HTMLDivElement>(null);
  const position = useRef<number | null>(null);
  const placeRef = useRef<(() => void) | null>(null);

  useImperativeHandle(ref, () => ({
    follow: (next) => {
      if (next === position.current) return;
      position.current = next;
      placeRef.current?.();
    },
  }), []);

  useEffect(() => {
    const root = rootRef.current;
    if (!root) return;
    const place = () => {
      const links = [...root.querySelectorAll<HTMLElement>('a')];
      const at = position.current;
      const from = at === null ? root.querySelector<HTMLElement>('a[aria-current]') : links.at(Math.floor(at));
      // offsetParent is null while the link sits in a closed group: hide the marker then.
      if (!from?.offsetParent) {
        root.removeAttribute('data-marked');
        return;
      }
      const to = (at === null ? undefined : links.at(Math.ceil(at))) ?? from;
      const part = at === null ? 0 : at % 1;
      const mix = (a: number, b: number) => a + (b - a) * part;
      const top = mix(offsetIn(root, from), offsetIn(root, to));
      root.style.setProperty('--marker-y', `${top.toFixed(1)}px`);
      root.style.setProperty('--marker-h', mix(from.offsetHeight, to.offsetHeight).toFixed(1));
      if (!root.hasAttribute('data-marked')) {
        // Apply the first position before the glide is switched on.
        void getComputedStyle(root.firstElementChild as Element).transform;
        root.setAttribute('data-marked', '');
      }
    };
    placeRef.current = place;
    place();
    // Text wrapping and opened groups move the links without a new position.
    const observer = new ResizeObserver(place);
    observer.observe(root);
    return () => {
      observer.disconnect();
    };
  }, [current]);

  return (
    <div ref={rootRef} className={`docs-tracked ${className}`}>
      <span aria-hidden="true" className="docs-marker" />
      {children}
    </div>
  );
}
