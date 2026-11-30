# Vendored viewer runtime

`preact-htm.js` is `preact/standalone.module.js` from the npm package
`htm@3.1.1` (Apache-2.0, see `LICENSE-htm.txt`). It bundles htm with the
Preact runtime and hooks (MIT, see `LICENSE-preact.txt`), about 13 KB.

The journal viewer loads it as a plain ES module: there is no build step,
no Node.js dependency for `go build`, and the page keeps `script-src 'self'`.

SHA-256: `72284e8e9079c87817145df1110f74e8a2aa040b2fc384922e18dfcb46fc1fd7`

To update, run `npm pack htm@<version>`, copy `package/preact/standalone.module.js`
here and update the checksum.
