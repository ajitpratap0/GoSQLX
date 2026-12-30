/** The motion system of src/app/motion.css, for code that animates in JavaScript. Seconds. */
export const EASE_OUT: [number, number, number, number] = [0.22, 1, 0.36, 1];
export const PRESS = 0.16;
export const SWAP = 0.22;
export const MOVE = 0.48;

/** Stiffness of the site's spring, per second. It settles in MOVE seconds, without a bounce. */
export const SPRING = 7.2 / MOVE;

export interface Motion {
  /** Distance from the resting place. */
  offset: number;
  /** Speed, in the unit of `offset` per second. */
  velocity: number;
}

/**
 * Where a critically damped spring is after `seconds`. Because speed carries
 * over, a new target bends the path instead of restarting it.
 */
export function spring({ offset, velocity }: Motion, seconds: number, stiffness = SPRING): Motion {
  const pull = velocity + stiffness * offset;
  const decay = Math.exp(-stiffness * seconds);
  return {
    offset: (offset + pull * seconds) * decay,
    velocity: (velocity - stiffness * pull * seconds) * decay,
  };
}

export const swap = { duration: SWAP, ease: EASE_OUT };
/** The same spring for the Motion library. */
export const move = { type: 'spring', stiffness: SPRING ** 2, damping: 2 * SPRING, mass: 1 } as const;

export const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;
