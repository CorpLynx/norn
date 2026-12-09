# Third-party code

Norn's own pages (`src/norn/web/static/app.html`, `src/norn/viz/`) contain no third-party code. The page
`norn routes build` writes bundles three libraries, inlined into the page, from `src/norn/routes/static/vendor/`:

| Library | Version | License | File |
|---|---|---|---|
| [Cytoscape.js](https://js.cytoscape.org/) | 3.20.0 | MIT | `vendor/LICENSE.cytoscape` |
| [cytoscape-klay](https://github.com/cytoscape/cytoscape.js-klay) | 3.1.4 | MIT | `vendor/LICENSE.cytoscape-klay` |
| [KLayJS](https://github.com/kieler/klayjs) | 0.4.1 | EPL-1.0 | `vendor/LICENSE.klayjs.html` |

The routes page's layout, colour handling and graph interaction (`routes/static/app.css`, `theme.js`, `graph.js`)
were adapted from tfroam's UI (`rover-python/ui`), which started as [Rover](https://github.com/im2nguyen/rover)'s
frontend (MIT). The colours now follow `docs/design-guide.md`.
