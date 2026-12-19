# TrickyBird

Minimalist browser-based web proxy with server-side URL vaulting (`/r/<id>` strict, `/i/<id>` interactive), header isolation, and zero external font or tracker calls.

## Important: GitHub Pages vs. Full Proxy Server

GitHub Pages only hosts **static files** (`dist/`) and cannot run the Node.js proxy backend (`server.ts`).

- **GitHub Pages** deploys the clean frontend UI immediately. From that UI you can optionally point to any self-hosted TrickyBird Node server URL.
- **Full Proxy Routing** (fetching, rewriting HTML/CSS/media, opaque `/r/` vault paths, `POST /go`, `POST /api/inspect`, and `GET /api/logs`) requires running `server.ts` on a Node.js host.

## Deploy Frontend to GitHub Pages

1. Push this repository to GitHub with `main` as the default branch.
2. In your repository, go to **Settings → Pages** and set **Source** to **GitHub Actions**.
3. The included workflow (`.github/workflows/pages.yml`) runs `npm ci && npm run build` and publishes `./dist`.
4. `vite.config.ts` uses `base: './'` so assets resolve cleanly under any `https://<user>.github.io/<repo>/` subpath.

## Run the Full Proxy Server Locally or on a Node Host

```bash
npm install
npm run build
npm start
```

The server listens on `PORT` (defaults to `3000`). Works on any Node 20+/22+ host (Render, Fly.io, Railway, Cloud Run, or a VPS).
