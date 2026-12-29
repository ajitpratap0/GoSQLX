// Renders the intro video: npm ci && npm run render
// Needs ffmpeg, a Chromium (CHROMIUM=/path/to/it) and the fonts Inter and JetBrains Mono installed.
import { execFileSync, spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

const root = fileURLToPath(new URL('.', import.meta.url));
const frames = path.join(root, 'output', 'frames');
const videos = path.join(root, '../../website/public/videos');
const profile = mkdtempSync(path.join(tmpdir(), 'intro-video-'));
const TIMEOUT_MS = 5 * 60 * 1000;

rmSync(frames, { recursive: true, force: true });
mkdirSync(videos, { recursive: true });

let finished;
const done = new Promise((resolve, reject) => {
  finished = { resolve, reject };
});
const server = await createServer({
  root,
  server: { port: 9123 },
  plugins: [{
    name: 'render-result',
    configureServer(s) {
      s.ws.on('intro-video:done', (result) => {
        if (result === 'Success') finished.resolve();
        else finished.reject(new Error(`Render failed: ${result}`));
      });
    },
  }],
});
await server.listen();

const url = new URL('/render.html', server.resolvedUrls.local[0]).href;
const browser = spawn(process.env.CHROMIUM ?? 'chromium', [
  '--headless', '--no-sandbox', `--user-data-dir=${profile}`, '--force-color-profile=srgb', url,
], { stdio: 'ignore' });
browser.on('error', finished.reject);
browser.on('exit', (code) => {
  finished.reject(new Error(`The browser stopped early (${String(code)})`));
});
const timer = setTimeout(() => {
  finished.reject(new Error('Rendering took too long'));
}, TIMEOUT_MS);

try {
  await done;
} finally {
  clearTimeout(timer);
  browser.kill();
  await server.close();
}

const ffmpeg = (...args) => execFileSync('ffmpeg', ['-v', 'error', '-y', ...args], { stdio: 'inherit' });
const video = path.join(videos, 'gosqlx-intro.mp4');
ffmpeg('-framerate', '30', '-i', path.join(frames, '%06d.png'),
  '-c:v', 'libx264', '-preset', 'veryslow', '-crf', '22', '-tune', 'animation', '-pix_fmt', 'yuv420p',
  '-colorspace', 'bt709', '-color_primaries', 'bt709', '-color_trc', 'bt709', '-vf', 'scale=out_color_matrix=bt709',
  '-movflags', '+faststart', '-map_metadata', '-1', video);
// Shown before the video plays: the finished syntax tree.
ffmpeg('-ss', '10', '-i', video, '-frames:v', '1', '-c:v', 'libwebp', '-quality', '82', path.join(videos, 'gosqlx-intro.webp'));
console.log(`${video}: ${Math.round(statSync(video).size / 1024)} KB`);
