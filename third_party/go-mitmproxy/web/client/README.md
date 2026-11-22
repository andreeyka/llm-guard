# go-mitmproxy journal viewer

This directory contains the v1.9.5 React client adapted to read the llm-guard journal over HTTP. The resizable table, split detail panel, and Bootstrap styles are shared with the upstream viewer. Journal rows show request size, local PII processing time, and the number of findings. The journal uses hash routes for rule filters, immutable versions, and individual occurrences. The MIT license is in ../../LICENSE.

Run `npm ci && npm run build` here to build from source. Go embeds the files under `build/`.

The checked-in offline build uses the React, ReactDOM, Bootstrap table and resize components from the published v1.9.5 client bundle. Its module entry mounts the journal components from `src/journal`. A normal Vite build imports those same components from the TSX entry points and replaces this offline build.

Reproduce the checked-in assets from a local copy of the named release with Python 3.

```sh
python3 offline/build.py "$(go env GOMODCACHE)/github.com/lqqyt2423/go-mitmproxy@v1.9.5/web/client/build/assets"
```

Run the synthetic browser checks from the repository root on a machine with loopback TCP, Go with CGO, Node.js and Chromium.

```sh
cd test/browser
npm ci
npx playwright install chromium
npm test
```
