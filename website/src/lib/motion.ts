/** The motion system of src/app/motion.css, for code that animates in JavaScript. Seconds. */
export const EASE_OUT: [number, number, number, number] = [0.22, 1, 0.36, 1];
export const PRESS = 0.16;
export const SWAP = 0.22;
export const MOVE = 0.32;

export const swap = { duration: SWAP, ease: EASE_OUT };
export const move = { duration: MOVE, ease: EASE_OUT };

export const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;
