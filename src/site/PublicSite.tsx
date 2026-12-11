import React, { useEffect, useLayoutEffect } from 'react';
import '@fontsource-variable/plus-jakarta-sans/index.css';
import { Layout } from './Layout';
import { Link, scrollToTarget, usePath } from './router';
import { Card, btnDark } from './ui';
import { Home } from './pages/Home';
import { HowItWorks } from './pages/HowItWorks';
import { FollowRequest } from './pages/FollowRequest';
import { Deploy } from './pages/Deploy';
import { Docs } from './pages/Docs';
import { Login } from './pages/Login';

const ROUTES: Record<string, { title: string; page: React.FC }> = {
  '/': { title: 'Costorah: know every AI agent at work, stop any of them in one click', page: Home },
  '/how-it-works': { title: 'How it works · Costorah', page: HowItWorks },
  '/follow-a-request': { title: 'Follow a request · Costorah', page: FollowRequest },
  '/deploy': { title: 'Deploy · Costorah', page: Deploy },
  '/docs': { title: 'Docs · Costorah', page: Docs },
  '/login': { title: 'Log in · Costorah', page: Login },
};

const NotFound: React.FC = () => (
  <section className="mx-auto max-w-[1280px] px-[18px] py-16">
    <Card className="max-w-xl">
      <h1 className="text-[28px] font-bold [font-family:inherit]">This page doesn't exist</h1>
      <p className="mt-2 text-[#3D3C39]">The link may be old or mistyped. Start from the home page or the docs.</p>
      <div className="mt-5 flex flex-wrap gap-2.5">
        <Link to="/" className={btnDark}>
          Go to the home page
        </Link>
        <Link to="/docs" className="inline-flex items-center rounded-full bg-[#F2F1EE] px-[18px] py-2.5 font-semibold">
          Open the docs
        </Link>
      </div>
    </Card>
  </section>
);

/** The public product site: home, the product pages and the way into the console. */
export default function PublicSite() {
  const path = usePath();
  const route = ROUTES[path];

  // this site is light; index.html and index.css default to the internal site's dark theme
  useLayoutEffect(() => {
    document.documentElement.classList.remove('dark');
    document.body.style.backgroundColor = '#ECEBE7';
    document.body.style.color = '#141414';
  }, []);

  useEffect(() => {
    document.title = route ? route.title : 'Page not found · Costorah';
    scrollToTarget();
  }, [path, route]);

  const Page = route ? route.page : NotFound;
  return (
    <Layout path={path}>
      <Page />
    </Layout>
  );
}
