import React from 'react';
import { CONSOLE_URL, CONTACT_URL, SSO_PROVIDER } from './config';
import { Link } from './router';
import { focus } from './ui';

const ACCENT = '#CFF26A';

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

/** The sign-in card (Google or Microsoft through the console) and the "new to Costorah" card under it.
 *  Used in the home page's hero and on /login. */
export const LoginPanel: React.FC<{ id?: string; className?: string; as?: 'h1' | 'h2' }> = ({ id, className = '', as = 'h2' }) => {
  const Heading = as;
  return (
  <div id={id} className={`scroll-mt-6 flex min-w-0 flex-col gap-3.5 ${className}`}>
    <div className="flex flex-col gap-3 rounded-[28px] bg-white p-[30px] shadow-[0_30px_60px_-40px_rgba(20,20,20,0.35)]">
      <Heading className="[font-family:inherit] mb-1 text-2xl font-bold">Log in to your console</Heading>
      {CONSOLE_URL ? (
        <>
          <a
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
      <Link to="/deploy#try" className={`rounded-full px-4 py-2.5 font-semibold text-[#141414] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white`} style={{ background: ACCENT }}>
        Run it yourself
      </Link>
    </div>
  </div>
  );
};
