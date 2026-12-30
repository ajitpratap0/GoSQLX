import { fileURLToPath } from 'node:url';
import motionCanvas from '@motion-canvas/vite-plugin';
import { defineConfig } from 'vite';

export default defineConfig({
  // The plugin is CommonJS, so its default export arrives wrapped.
  plugins: [(motionCanvas.default ?? motionCanvas)({ project: './src/project.ts' })],
  // The scenes import the website's demo data and SQL colouring.
  server: { fs: { allow: [fileURLToPath(new URL('../..', import.meta.url))] } },
});
