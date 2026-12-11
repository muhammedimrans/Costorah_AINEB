import React, { Suspense, lazy } from 'react';
import ReactDOM from 'react-dom/client';
import './index.css';

// Two sites from one codebase, chosen at build time:
//   default             the public product site (src/site): Cloudflare Pages
//   VITE_SITE=internal  the internal explainer and research tools: GitHub Pages
// The condition is a build-time constant, so each bundle contains only its own site.
const Site =
  import.meta.env.VITE_SITE === 'internal' ? lazy(() => import('./InternalApp')) : lazy(() => import('./site/PublicSite'));

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <Suspense fallback={null}>
      <Site />
    </Suspense>
  </React.StrictMode>
);
