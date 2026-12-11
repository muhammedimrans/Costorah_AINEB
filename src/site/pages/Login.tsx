import React from 'react';
import { LoginPanel } from '../LoginPanel';
import { Link } from '../router';
import { link } from '../ui';

/** /login: one place to sign in, from every "Log in" on the site. */
export const Login: React.FC = () => (
  <section className="mx-auto flex min-h-[calc(100vh-220px)] max-w-[1280px] flex-col items-center justify-center px-[18px] py-14">
    <LoginPanel as="h1" className="w-full max-w-[440px]" />
    <p className="mt-6 text-center text-sm text-[#6B6A66]">
      Not sure what Costorah does?{' '}
      <Link to="/how-it-works" className={link}>
        See how it works
      </Link>
    </p>
  </section>
);
