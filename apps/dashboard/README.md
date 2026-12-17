# PNS Dashboard (`apps/dashboard`)

The React + TypeScript + Vite + Tailwind CSS management dashboard lives at the workspace root (`src/`, `index.html`, `vite.config.ts`) for direct container deployment and is mirrored/built for the Go Fiber controller via `npm run build` (`dist/`).

## Build for Go Controller Embedding / Nginx Serving

```bash
npm install
npm run build
```

The generated static bundle in `/dist` is served directly by Nginx (`deploy/nginx/pns.conf`) or embedded by the controller container (`deploy/Dockerfile.controller`).
