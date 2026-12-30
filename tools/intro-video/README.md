# Intro video

The source of the video behind "Watch the intro" on [gosqlx.dev](https://gosqlx.dev), made with [Motion Canvas](https://motioncanvas.io) (MIT). The SQL, tokens, syntax tree and translations come from `website/src/generated/home-demos.json`, so they are real GoSQLX output.

```bash
npm ci
npm start        # edit with a live preview at http://localhost:9000
npm run render   # writes website/public/videos/gosqlx-intro.mp4 and its poster image
```

Rendering takes about a minute. It needs `ffmpeg`, a Chromium (`CHROMIUM=/path/to/chromium` if it is not on your `PATH`) and the fonts Inter and JetBrains Mono installed.

The files are not rebuilt in CI. Render them again after changing a scene or the homepage demo queries.
