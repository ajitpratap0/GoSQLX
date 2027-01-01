// Loaded by render.mjs in a headless browser. Plays the project once and sends every frame to disk.
import { Renderer, RendererResult, Vector2 } from '@motion-canvas/core';
import project from './project?project';
import { FONTS } from './style';

await Promise.all(FONTS.map((font) => document.fonts.load(font)));

const renderer = new Renderer(project);
renderer.onFinished.subscribe((result) => {
  import.meta.hot?.send('intro-video:done', RendererResult[result]);
});
await renderer.render({
  name: 'frames',
  range: [0, Infinity],
  fps: 30,
  size: new Vector2(1280, 720),
  resolutionScale: 1,
  colorSpace: 'srgb',
  background: null,
  exporter: {
    name: '@motion-canvas/core/image-sequence',
    options: { fileType: 'image/png', quality: 100, groupByScene: false },
  },
});
