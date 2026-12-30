import { Txt, type View2D } from '@motion-canvas/2d';
import { all, createRef, delay } from '@motion-canvas/core';
import { COLORS, SANS } from './style';

/** The line of text at the top that says what is happening. Returns a function that changes it. */
export function addCaption(view: View2D) {
  let current = createRef<Txt>();
  view.add(<Txt ref={current} />);

  return function* say(text: string) {
    const previous = current();
    current = createRef<Txt>();
    view.add(
      <Txt ref={current} text={text} y={-268} opacity={0} fontFamily={SANS} fontWeight={600} fontSize={44} fill={COLORS.fg} />,
    );
    yield* all(
      previous.opacity(0, 0.25),
      previous.y(-280, 0.25),
      delay(0.15, all(current().opacity(1, 0.35), current().y(-280, 0).to(-268, 0.35))),
    );
    previous.remove();
  };
}
