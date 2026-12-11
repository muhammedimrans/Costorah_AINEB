import React, { useEffect, useState } from 'react';

/** The public site's pages. Real paths: Cloudflare Pages serves index.html for any path (no 404.html). */
export const PAGES = [
  { path: '/how-it-works', label: 'How it works' },
  { path: '/follow-a-request', label: 'Follow a request' },
  { path: '/deploy', label: 'Deploy' },
  { path: '/docs', label: 'Docs' },
] as const;

const clean = (p: string) => (p.length > 1 ? p.replace(/\/+$/, '') : p) || '/';

const NAV_EVENT = 'site:navigate';

export function navigate(to: string) {
  if (to === `${window.location.pathname}${window.location.hash}`) {
    scrollToTarget();
    return;
  }
  history.pushState(null, '', to);
  window.dispatchEvent(new Event(NAV_EVENT));
}

/** After a page change: scroll to #anchor if there is one, otherwise to the top. */
export function scrollToTarget() {
  const id = decodeURIComponent(window.location.hash.slice(1));
  const el = id ? document.getElementById(id) : null;
  if (el) el.scrollIntoView({ block: 'start' });
  else window.scrollTo({ top: 0 });
}

export function usePath(): string {
  const [path, setPath] = useState(() => clean(window.location.pathname));
  useEffect(() => {
    const on = () => setPath(clean(window.location.pathname));
    window.addEventListener('popstate', on);
    window.addEventListener(NAV_EVENT, on);
    return () => {
      window.removeEventListener('popstate', on);
      window.removeEventListener(NAV_EVENT, on);
    };
  }, []);
  return path;
}

type LinkProps = React.AnchorHTMLAttributes<HTMLAnchorElement> & { to: string };

/** An in-site link: a real href (works with middle-click and copy link), handled without a page reload. */
export const Link: React.FC<LinkProps> = ({ to, onClick, ...rest }) => (
  <a
    href={to}
    onClick={(e) => {
      onClick?.(e);
      if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      e.preventDefault();
      navigate(to);
    }}
    {...rest}
  />
);
