'use client';

import { useEffect, useImperativeHandle, useRef, type Dispatch, type ReactNode, type Ref } from 'react';
import { reducedMotion, spring, type Motion } from '@/lib/motion';
import './toc.css';

export interface TrackedListHandle {
  /**
   * Put the marker between two links: 2.5 is halfway from the third link to the fourth.
   * It counts every link in the list, so use it only where none of them can be hidden.
   */
  follow: Dispatch<number>;
}

/** Where the marker is drawn, where it is going, and how fast it moves. In pixels. */
interface Marker {
  top: number;
  height: number;
  goal: { top: number; height: number };
  speed: { top: number; height: number };
  /** Time of the last drawn frame, and the request for the next one. */
  drawn: number;
  frame: number;
}

const arrived = ({ offset, velocity }: Motion) => Math.abs(offset) < 0.1 && Math.abs(velocity) < 2;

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
 * whenever that link does; it travels there on the site's spring. A list that tracks scrolling drives it with `follow` instead,
 * and then the marker is exactly where the scroll position puts it.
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
  const marker = useRef<Marker | null>(null);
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

    const draw = ({ top, height }: Marker) => {
      root.style.setProperty('--marker-y', `${top.toFixed(2)}px`);
      root.style.setProperty('--marker-h', height.toFixed(2));
    };
    const step = (now: number) => {
      const m = marker.current;
      if (!m) return;
      const seconds = Math.max(0, now - m.drawn) / 1000;
      const top = spring({ offset: m.top - m.goal.top, velocity: m.speed.top }, seconds);
      const height = spring({ offset: m.height - m.goal.height, velocity: m.speed.height }, seconds);
      const done = arrived(top) && arrived(height);
      m.top = m.goal.top + (done ? 0 : top.offset);
      m.height = m.goal.height + (done ? 0 : height.offset);
      m.speed = done ? { top: 0, height: 0 } : { top: top.velocity, height: height.velocity };
      m.drawn = now;
      m.frame = done ? 0 : requestAnimationFrame(step);
      draw(m);
    };
    const stop = () => {
      if (marker.current) cancelAnimationFrame(marker.current.frame);
    };

    const place = () => {
      const links = [...root.querySelectorAll<HTMLElement>('a')];
      const at = position.current;
      const from = at === null ? root.querySelector<HTMLElement>('a[aria-current]') : links.at(Math.floor(at));
      // offsetParent is null while the link sits in a closed group: hide the marker then.
      if (!from?.offsetParent) {
        stop();
        marker.current = null;
        root.removeAttribute('data-marked');
        return;
      }
      const to = (at === null ? undefined : links.at(Math.ceil(at))) ?? from;
      const part = at === null ? 0 : at % 1;
      const mix = (a: number, b: number) => a + (b - a) * part;
      const goal = {
        top: mix(offsetIn(root, from), offsetIn(root, to)),
        height: mix(from.offsetHeight, to.offsetHeight),
      };
      const m = marker.current;
      if (!m || at !== null || reducedMotion()) {
        // Scrolling places it directly. The first position is no move either, so it never flies in.
        stop();
        marker.current = { ...goal, goal, speed: { top: 0, height: 0 }, drawn: 0, frame: 0 };
        draw(marker.current);
        root.setAttribute('data-marked', '');
        return;
      }
      m.goal = goal;
      if (m.frame) return;
      // The time of the frame on screen, so it leaves together with the rows of useMoveOnChange.
      m.drawn = Number(document.timeline.currentTime);
      m.frame = requestAnimationFrame(step);
    };
    placeRef.current = place;
    place();
    // Text wrapping and opened groups move the links without a new position.
    const observer = new ResizeObserver(place);
    observer.observe(root);
    return () => {
      observer.disconnect();
      stop();
      if (marker.current) marker.current.frame = 0;
    };
  }, [current]);

  return (
    <div ref={rootRef} className={`docs-tracked ${className}`}>
      <span aria-hidden="true" className="docs-marker" />
      {children}
    </div>
  );
}
