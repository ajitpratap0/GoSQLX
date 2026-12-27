This is a [Next.js](https://nextjs.org) project bootstrapped with [`create-next-app`](https://nextjs.org/docs/app/api-reference/cli/create-next-app).

## Getting Started

First, run the development server:

```bash
npm run dev
# or
yarn dev
# or
pnpm dev
# or
bun dev
```

Open [http://localhost:3000](http://localhost:3000) with your browser to see the result.

### Playground WASM

The playground runs the GoSQLX parser compiled to WebAssembly. `scripts/build-wasm.sh`
builds `public/wasm/gosqlx.wasm` and `wasm_exec.js` from the Go sources in this repo:

- `npm run build` always rebuilds it (prebuild), so every deploy ships the current parser.
- `npm run dev` builds it only if it is missing; run `npm run wasm` after changing Go code.
- Requires Go 1.27+ locally. On Vercel, a pinned, checksum-verified Go toolchain is downloaded.

The WASM files are build output and are not committed.

### "Last updated" dates

Docs pages show the git date of their last change. Vercel clones only the latest commits,
so `npm run build` first runs `scripts/fetch-history.sh` to complete the history. A page
whose date is still unknown shows none.

You can start editing the page by modifying `app/page.tsx`. The page auto-updates as you edit the file.

This project uses [`next/font`](https://nextjs.org/docs/app/building-your-application/optimizing/fonts) to automatically optimize and load [Geist](https://vercel.com/font), a new font family for Vercel.

## Learn More

To learn more about Next.js, take a look at the following resources:

- [Next.js Documentation](https://nextjs.org/docs) - learn about Next.js features and API.
- [Learn Next.js](https://nextjs.org/learn) - an interactive Next.js tutorial.

You can check out [the Next.js GitHub repository](https://github.com/vercel/next.js) - your feedback and contributions are welcome!

## Deploy on Vercel

The easiest way to deploy your Next.js app is to use the [Vercel Platform](https://vercel.com/new?utm_medium=default-template&filter=next.js&utm_source=create-next-app&utm_campaign=create-next-app-readme) from the creators of Next.js.

Check out our [Next.js deployment documentation](https://nextjs.org/docs/app/building-your-application/deploying) for more details.
