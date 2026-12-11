import React from 'react';
import { CONSOLE_URL, CONTACT_URL, REPO_URL } from './config';
import { Link, PAGES } from './router';
import { C, focus } from './ui';

export const Mark: React.FC = () => (
  <span className="flex h-[34px] w-[34px] items-center justify-center rounded-[10px] bg-[#141414]" aria-hidden="true">
    <svg width="21" height="21" viewBox="0 0 64 64">
      <path d="M48.85 46.14 A22 22 0 1 1 48.85 17.86" fill="none" stroke={C.accent} strokeWidth="8" strokeLinecap="round" />
      <circle cx="32" cy="32" r="7" fill="#FFFFFF" />
    </svg>
  </span>
);

/** Log in: on the home page, the sign-in card; elsewhere, the console's own sign-in page. */
const loginHref = (path: string) => (path === '/' || !CONSOLE_URL ? '/#login' : `${CONSOLE_URL}/`);

export const Layout: React.FC<{ path: string; children: React.ReactNode }> = ({ path, children }) => {
  const login = loginHref(path);
  return (
    <div className="min-h-screen bg-[#ECEBE7] p-3.5 text-[16px] leading-normal text-[#141414] [font-family:'Plus_Jakarta_Sans_Variable',system-ui,sans-serif]">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-3 focus:z-50 focus:rounded-full focus:bg-white focus:px-4 focus:py-2 focus:font-semibold"
      >
        Skip to content
      </a>
      <header className="mx-auto flex max-w-[1280px] flex-wrap items-center gap-x-6 gap-y-3 rounded-[22px] bg-white py-3 pl-[18px] pr-3.5">
        <Link to="/" aria-label="Costorah home" className={`flex items-center gap-2.5 rounded-xl ${focus}`}>
          <Mark />
          <span className="text-xl font-bold">Costorah</span>
        </Link>
        <nav aria-label="Main" className="order-last -mx-1 flex w-full gap-1 overflow-x-auto px-1 font-medium [scrollbar-width:none] md:order-none md:mx-0 md:w-auto md:flex-1 md:px-0">
          {PAGES.map((p) => (
            <Link
              key={p.path}
              to={p.path}
              aria-current={path === p.path ? 'page' : undefined}
              className={`shrink-0 whitespace-nowrap rounded-full px-3.5 py-1.5 ${focus} ${
                path === p.path ? 'bg-[#141414] text-white' : 'hover:bg-[#F2F1EE]'
              }`}
            >
              {p.label}
            </Link>
          ))}
        </nav>
        {login.startsWith('/') ? (
          <Link to={login} className={`ml-auto rounded-full bg-[#F2F1EE] px-[18px] py-2.5 font-semibold md:ml-0 ${focus}`}>
            Log in
          </Link>
        ) : (
          <a href={login} className={`ml-auto rounded-full bg-[#F2F1EE] px-[18px] py-2.5 font-semibold md:ml-0 ${focus}`}>
            Log in
          </a>
        )}
        <a href={CONTACT_URL} className={`hidden rounded-full bg-[#141414] px-[18px] py-2.5 font-semibold text-white sm:inline-block ${focus}`}>
          Book a demo
        </a>
      </header>

      <main id="main">{children}</main>

      <footer className="mx-auto mt-4 grid max-w-[1280px] gap-6 rounded-[22px] bg-white px-[26px] py-7 text-sm sm:grid-cols-[1.4fr_1fr_1fr_1fr]">
        <div>
          <span className="flex items-center gap-2.5">
            <Mark />
            <span className="text-lg font-bold">Costorah</span>
          </span>
          <p className="mt-3 max-w-[26em] text-[#6B6A66]">
            A security gateway that ties every AI agent to the person it works for, checks each request, and can stop any agent in
            one click.
          </p>
        </div>
        <FooterCol title="Product">
          <Link to="/how-it-works" className={`rounded ${focus}`}>How it works</Link>
          <Link to="/follow-a-request" className={`rounded ${focus}`}>Follow a request</Link>
          <Link to="/#login" className={`rounded ${focus}`}>Log in</Link>
        </FooterCol>
        <FooterCol title="Use it">
          <Link to="/deploy" className={`rounded ${focus}`}>Deploy</Link>
          <Link to="/docs" className={`rounded ${focus}`}>Docs</Link>
          <a href={REPO_URL} className={`rounded ${focus}`}>Source code</a>
        </FooterCol>
        <FooterCol title="Talk to us">
          <a href={CONTACT_URL} className={`rounded ${focus}`}>Book a demo</a>
          <a href="mailto:costorah@gmail.com" className={`rounded ${focus}`}>costorah@gmail.com</a>
        </FooterCol>
        <p className="text-[#6B6A66] sm:col-span-4">© 2026 Costorah. Open source.</p>
      </footer>
    </div>
  );
};

const FooterCol: React.FC<{ title: string; children: React.ReactNode }> = ({ title, children }) => (
  <div>
    <p className="font-semibold">{title}</p>
    <div className="mt-2 flex flex-col items-start gap-1.5 text-[#3D3C39] [&_a:hover]:text-black">{children}</div>
  </div>
);
