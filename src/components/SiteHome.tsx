import React, { useEffect, useRef } from 'react';
import '@fontsource-variable/plus-jakarta-sans/index.css';

/**
 * The public home page: what Costorah is, then the way into the console.
 * Same look as the console (warm grey page, white rounded cards, lime accent, black cards).
 *
 * Settings, read at build time (Cloudflare Pages: Settings > Environment variables):
 *   VITE_CONSOLE_URL   where the console runs, e.g. https://console.example.com (no trailing slash).
 *                      Unset: the log-in card says sign-in is not open yet.
 *   VITE_SSO_PROVIDER  google (default) or microsoft: the label on the sign-in button. The console decides
 *                      which provider it really uses (CONSOLE_OIDC) and who may enter (admin_users).
 *   VITE_CONTACT_URL   where "Book a demo" goes. Unset: an e-mail to costorah@gmail.com.
 */
const env = (import.meta as unknown as { env: Record<string, string | undefined> }).env;
const CONSOLE_URL = (env.VITE_CONSOLE_URL || '').replace(/\/+$/, '');
const SSO_PROVIDER = (env.VITE_SSO_PROVIDER || 'google').toLowerCase() === 'microsoft' ? 'microsoft' : 'google';
const REPO_URL = 'https://github.com/muhammedimrans/Costorah_AINEB';
const CONTACT_URL = env.VITE_CONTACT_URL || 'mailto:costorah@gmail.com?subject=Costorah%20demo';

const ACCENT = '#CFF26A';
const focus = 'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#141414]';
const pill = 'rounded-full bg-white px-4 py-2 text-sm font-semibold';

const GoogleIcon = () => (
  <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">
    <path
      fill="currentColor"
      d="M21.6 12.2c0-.7-.1-1.4-.2-2H12v3.8h5.4a4.6 4.6 0 0 1-2 3v2.5h3.2c1.9-1.7 3-4.3 3-7.3z M12 22c2.7 0 5-.9 6.6-2.4l-3.2-2.5c-.9.6-2 1-3.4 1-2.6 0-4.8-1.8-5.6-4.1H3.1v2.6A10 10 0 0 0 12 22z M6.4 14a6 6 0 0 1 0-3.9V7.5H3.1a10 10 0 0 0 0 9.1z M12 5.9c1.5 0 2.8.5 3.8 1.5l2.9-2.9A10 10 0 0 0 3.1 7.5l3.3 2.6C7.2 7.7 9.4 5.9 12 5.9z"
    />
  </svg>
);
const MicrosoftIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">
    <path fill="currentColor" d="M2 2h9.5v9.5H2z M12.5 2H22v9.5h-9.5z M2 12.5h9.5V22H2z M12.5 12.5H22V22h-9.5z" />
  </svg>
);

const Mark = () => (
  <span className="flex h-[34px] w-[34px] items-center justify-center rounded-[10px] bg-[#141414]" aria-hidden="true">
    <svg width="21" height="21" viewBox="0 0 64 64">
      <path d="M48.85 46.14 A22 22 0 1 1 48.85 17.86" fill="none" stroke={ACCENT} strokeWidth="8" strokeLinecap="round" />
      <circle cx="32" cy="32" r="7" fill="#FFFFFF" />
    </svg>
  </span>
);

const STEPS = [
  ['Show the pass', 'and prove the agent holds its key'],
  ["Check it isn't revoked", 'agent, person and pass'],
  ['Ask your policy', 'risky actions wait for a person'],
  ['Write it down', 'in a signed audit log'],
];
const WORKS_WITH = [
  'Google sign-in',
  'Microsoft Entra ID',
  'SPIFFE / SPIRE',
  'Open Policy Agent',
  'Envoy',
  'Kubernetes + Tetragon',
  'Post-quantum TLS',
];

export const SiteHome: React.FC<{ onOpen: (slug: string) => void }> = ({ onOpen }) => {
  const signInRef = useRef<HTMLAnchorElement>(null);
  const loginRef = useRef<HTMLDivElement>(null);

  // The rest of the site is dark; this page is not. Match the page behind overscroll and the browser bar.
  useEffect(() => {
    const prev = document.body.style.backgroundColor;
    document.body.style.backgroundColor = '#ECEBE7';
    document.documentElement.classList.remove('dark');
    return () => {
      document.body.style.backgroundColor = prev;
      document.documentElement.classList.add('dark');
    };
  }, []);

  const goLogin = (e: React.MouseEvent) => {
    e.preventDefault();
    loginRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    signInRef.current?.focus({ preventScroll: true });
  };
  const page = (slug: string) => (e: React.MouseEvent) => {
    e.preventDefault();
    onOpen(slug);
  };

  return (
    <div className="min-h-screen bg-[#ECEBE7] p-3.5 text-[16px] leading-normal text-[#141414] [font-family:'Plus_Jakarta_Sans_Variable',system-ui,sans-serif]">
      <header className="mx-auto flex max-w-[1280px] flex-wrap items-center gap-x-7 gap-y-3 rounded-[22px] bg-white py-3 pl-[18px] pr-3.5">
        <span className="flex items-center gap-2.5">
          <Mark />
          <span className="text-xl font-bold">Costorah</span>
        </span>
        <nav aria-label="Main" className="hidden flex-1 flex-wrap md:flex gap-x-6 gap-y-1.5 font-medium">
          <a href="#how-it-works" onClick={page('how-it-works')} className={`rounded hover:text-black ${focus}`}>
            How it works
          </a>
          <a href="#follow-a-request" onClick={page('follow-a-request')} className={`rounded hover:text-black ${focus}`}>
            Follow a request
          </a>
          <a href="#deploy" onClick={page('deploy')} className={`rounded hover:text-black ${focus}`}>
            Deploy
          </a>
          <a href={REPO_URL} className={`rounded hover:text-black ${focus}`}>
            Docs
          </a>
        </nav>
        <a href="#login" onClick={goLogin} className={`ml-auto rounded-full md:ml-0 bg-[#F2F1EE] px-[18px] py-2.5 font-semibold ${focus}`}>
          Log in
        </a>
        <a href={CONTACT_URL} className={`hidden rounded-full bg-[#141414] px-[18px] py-2.5 font-semibold text-white sm:inline-block ${focus}`}>
          Book a demo
        </a>
      </header>

      <main id="main">
        <section className="mx-auto flex max-w-[1280px] flex-wrap items-center gap-12 px-[18px] pb-16 pt-[72px]">
          <div className="min-w-0 flex-[1_1_560px]">
            <span className={`${pill} inline-flex items-center gap-2 py-1.5`}>
              <span className="h-2 w-2 rounded-full bg-[#2FA36B]" aria-hidden="true" />
              Security gateway for AI agents
            </span>
            <h1 className="[font-family:inherit] mt-[22px] text-[clamp(44px,5.2vw,72px)] font-bold leading-[1.02] tracking-[-0.03em]">
              Know every AI agent at work. Stop any of them in one click.
            </h1>
            <p className="mt-[22px] max-w-[33em] text-[19px] text-[#3D3C39]">
              Each agent gets a short-lived pass that names the person it works for. Every request is checked against your
              rules, written to a signed record, and can be cut off on every gateway within milliseconds.
            </p>
            <ul className="mt-7 flex flex-wrap gap-2.5">
              <li className={pill}>Every agent tied to a person</li>
              <li className={pill}>Cut off in about 20 ms</li>
              <li className={pill}>Signed record of every action</li>
            </ul>
          </div>

          <div id="login" ref={loginRef} className="flex min-w-0 flex-[0_1_420px] flex-col gap-3.5">
            <div className="flex flex-col gap-3 rounded-[28px] bg-white p-[30px] shadow-[0_30px_60px_-40px_rgba(20,20,20,0.35)]">
              <h2 className="[font-family:inherit] mb-1 text-2xl font-bold">Log in to your console</h2>
              {CONSOLE_URL ? (
                <>
                  <a
                    ref={signInRef}
                    href={`${CONSOLE_URL}/api/sso/start`}
                    className={`flex items-center justify-center gap-2.5 rounded-full bg-[#141414] px-[18px] py-3.5 font-semibold text-white ${focus}`}
                  >
                    {SSO_PROVIDER === 'microsoft' ? <MicrosoftIcon /> : <GoogleIcon />}
                    Continue with {SSO_PROVIDER === 'microsoft' ? 'Microsoft' : 'Google'}
                  </a>
                  <p className="text-center text-[13px] text-[#6B6A66]">
                    You sign in with your own account; Costorah never sees your password.
                  </p>
                  <p className="mt-1 rounded-2xl bg-[#F2F1EE] px-4 py-3 text-sm text-[#3D3C39]">
                    The console is open to invited accounts only while we're in early access. To get one,{' '}
                    <a href={CONTACT_URL} className={`rounded font-semibold underline underline-offset-2 ${focus}`}>
                      book a demo
                    </a>
                    .
                  </p>
                </>
              ) : (
                <p className="rounded-2xl bg-[#F2F1EE] px-4 py-3 text-[#3D3C39]">
                  Sign-in isn't open yet. To see the console,{' '}
                  <a href={CONTACT_URL} className={`rounded font-semibold underline underline-offset-2 ${focus}`}>
                    book a demo
                  </a>
                  .
                </p>
              )}
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-[22px] bg-[#141414] px-[22px] py-[18px] text-white">
              <span>
                <span className="block font-semibold">New to Costorah?</span>
                <span className="text-sm text-[#B9B8B3]">Try it on your laptop in ten minutes</span>
              </span>
              <a href="#deploy" onClick={page('deploy')} className={`rounded-full px-4 py-2.5 font-semibold text-[#141414] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white`} style={{ background: ACCENT }}>
                Run it yourself
              </a>
            </div>
          </div>
        </section>

        <section id="how" aria-label="What it does" className="mx-auto max-w-[1280px] px-[18px] pb-10 pt-2">
          <div className="grid gap-4 [grid-template-columns:repeat(auto-fit,minmax(270px,1fr))]">
            <div className="min-w-0 rounded-[22px] bg-white p-[26px] sm:col-span-2">
              <h2 className="[font-family:inherit] text-[22px] font-bold">Every request, checked in four steps</h2>
              <p className="mb-[18px] mt-1 text-[#6B6A66]">About 5 milliseconds, before the request reaches your systems</p>
              <ol className="grid grid-cols-1 gap-3 min-[480px]:grid-cols-2 lg:grid-cols-4">
                {STEPS.map(([title, sub], i) => (
                  <li key={title} className="rounded-2xl bg-[#F2F1EE] p-3.5">
                    <span className="text-[13px] font-bold text-[#6B6A66]">{i + 1}</span>
                    <p className="mt-1 font-semibold">{title}</p>
                    <p className="mt-0.5 text-sm text-[#3D3C39]">{sub}</p>
                  </li>
                ))}
              </ol>
            </div>

            <div
              className="flex min-h-[240px] flex-col rounded-[22px] p-[26px]"
              style={{ background: `linear-gradient(160deg, #FF9F5A 0%, #FFD36B 48%, ${ACCENT} 100%)` }}
            >
              <h2 className="[font-family:inherit] text-[22px] font-bold">Kill switch</h2>
              <p className="mt-1">Block an agent, a person or one pass</p>
              <span className="flex-1" />
              <p className="text-[52px] font-bold leading-none tracking-[-2px]">20 ms</p>
              <p className="mt-1.5 text-sm">median from the click until the gateways refuse it, in one region (about 0.15 s across zones)</p>
            </div>

            <div id="proof" className="flex min-h-[240px] flex-col rounded-[22px] bg-[#141414] p-[26px] text-white">
              <h2 className="[font-family:inherit] text-[22px] font-bold">Tested on real machines</h2>
              <p className="mt-1 text-[#B9B8B3]">24-hour run on Google Cloud, faults injected on purpose</p>
              <span className="flex-1" />
              <p className="text-[40px] font-bold leading-[1.05] tracking-[-1px]">0 of 594,432</p>
              <p className="mt-1.5 text-sm text-[#B9B8B3]">requests failed outside the injected faults (first four hours)</p>
            </div>

            <div className="rounded-[22px] bg-white p-[26px]">
              <h2 className="[font-family:inherit] text-[22px] font-bold">Stops agents that read something sneaky</h2>
              <p className="mt-2 text-[#3D3C39]">Once an agent has read an outside page, payments and deletes wait for a person's yes.</p>
            </div>
            <div className="rounded-[22px] bg-white p-[26px]">
              <h2 className="[font-family:inherit] text-[22px] font-bold">No way around it</h2>
              <p className="mt-2 text-[#3D3C39]">On laptops and in Kubernetes, the operating system refuses an agent's other connections.</p>
            </div>
            <div className="min-w-0 rounded-[22px] p-[26px] sm:col-span-2" style={{ background: ACCENT }}>
              <h2 className="[font-family:inherit] text-[22px] font-bold">Works with what you run</h2>
              <ul className="mt-2.5 flex flex-wrap gap-2">
                {WORKS_WITH.map((w) => (
                  <li key={w} className="rounded-full bg-white/75 px-3.5 py-1.5 text-sm font-semibold">
                    {w}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </section>
      </main>

      <footer className="mx-auto flex max-w-[1280px] flex-wrap justify-between gap-x-7 gap-y-2.5 px-[18px] pb-7 pt-[18px] text-sm text-[#6B6A66]">
        <span>© 2026 Costorah</span>
        <span>
          Open source on{' '}
          <a href={REPO_URL} className={`rounded text-[#141414] underline underline-offset-2 ${focus}`}>
            GitHub
          </a>
          {' '}and the{' '}
          <a href="#research" onClick={page('research')} className={`rounded text-[#141414] underline underline-offset-2 ${focus}`}>
            research behind it
          </a>
        </span>
      </footer>
    </div>
  );
};
