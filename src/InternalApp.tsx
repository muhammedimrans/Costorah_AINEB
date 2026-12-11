import React, { useEffect, useLayoutEffect, useState } from 'react';
// The internal explainer and research site (built with VITE_SITE=internal, published on GitHub Pages).
// The public product site is src/site/; it never links here.
import '@fontsource-variable/bricolage-grotesque/opsz.css';
import '@fontsource-variable/lexend/index.css';
import '@fontsource/ibm-plex-mono/400.css';
import '@fontsource/ibm-plex-mono/500.css';
import { MarketStrategyView } from './components/MarketStrategyView';
import { ScaleSimulatorView } from './components/ScaleSimulatorView';
import { TokenSecurityLabView } from './components/TokenSecurityLabView';
import { FailOpenAuditorView } from './components/FailOpenAuditorView';
import { ResearchCorpusView } from './components/ResearchCorpusView';
import { TrafficFlowView } from './components/TrafficFlowView';
import { ProtocolExplorerView } from './components/ProtocolExplorerView';
import { DeployView } from './components/DeployView';
import { Logo, BRAND } from './components/Logo';
import { StoryView } from './components/StoryView';

type TabId = 'story' | 'flow' | 'protocols' | 'deploy' | 'strategy' | 'scale' | 'token' | 'failopen' | 'corpus';

/** Pages for everyone first; the engineer and analyst tools after a divider. Each page has its own link (#slug). */
const PRIMARY: { id: TabId; label: string; slug: string }[] = [
  { id: 'story', label: 'How it works', slug: 'how-it-works' },
  { id: 'flow', label: 'Follow a request', slug: 'follow-a-request' },
  { id: 'protocols', label: 'Protocols', slug: 'protocols' },
  { id: 'deploy', label: 'Deploy', slug: 'deploy' },
];
const TOOLS: { id: TabId; label: string; slug: string }[] = [
  { id: 'strategy', label: 'Market', slug: 'market' },
  { id: 'scale', label: 'Scale and eBPF', slug: 'scale' },
  { id: 'token', label: 'Token lab', slug: 'token-lab' },
  { id: 'failopen', label: 'Fail-open auditor', slug: 'fail-open-auditor' },
  { id: 'corpus', label: 'Research', slug: 'research' },
];
const ALL = [...PRIMARY, ...TOOLS];
const fromHash = (): TabId => ALL.find((t) => `#${t.slug}` === window.location.hash)?.id ?? 'story';

export function InternalApp() {
  // index.html is set up for the public site; this one is dark
  useLayoutEffect(() => {
    document.documentElement.classList.add('dark');
    document.body.style.background = '#12101c';
    document.body.className = 'text-slate-100 antialiased selection:bg-emerald-400/30 selection:text-emerald-100';
    document.title = 'Costorah AINEB: how every AI agent request is proven, checked and bound to a human';
  }, []);
  const [activeTab, setActiveTabState] = useState<TabId>(() => (typeof window === 'undefined' ? 'story' : fromHash()));
  const setActiveTab = (t: TabId) => {
    setActiveTabState(t);
    const slug = ALL.find((x) => x.id === t)?.slug;
    if (slug && window.location.hash !== `#${slug}`) history.pushState(null, '', `#${slug}`);
  };
  useEffect(() => {
    const onPop = () => setActiveTabState(fromHash());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);
  useEffect(() => {
    window.scrollTo({ top: 0 });
  }, [activeTab]);
  const [inspectedFilePath, setInspectedFilePath] = useState<string>('/deep-research-report.md');

  const handleInspectFile = (filePath: string) => {
    setInspectedFilePath(filePath);
    setActiveTab('corpus');
  };

  return (
    <div className="min-h-screen flex flex-col bg-[#12101c] text-slate-100">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-3 focus:z-50 focus:rounded-md focus:bg-paper focus:px-3 focus:py-2 focus:text-[#12101c]">
        Skip to content
      </a>
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center sm:gap-8 sm:px-6 sm:py-3.5 border-b border-line bg-[#12101c]/90 backdrop-blur sticky top-0 z-30">
        {/* Zone 1: Single text element wordmark */}
        <a
          href="#top"
          onClick={(e) => {
            e.preventDefault();
            setActiveTab('story');
          }}
          aria-label={`${BRAND.name} ${BRAND.product}: home`}
          className="whitespace-nowrap shrink-0 rounded-md focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-tether"
        >
          <Logo />
        </a>

        <nav aria-label="Primary" className="-mx-1 flex w-full items-center gap-1 overflow-x-auto px-1 pb-1 text-[15px] sm:mx-0 sm:w-auto sm:px-0 sm:pb-0 [scrollbar-width:none]">
          {PRIMARY.map((item) => (
            <a
              key={item.id}
              href={`#${item.slug}`}
              onClick={(e) => {
                e.preventDefault();
                setActiveTab(item.id);
              }}
              aria-current={activeTab === item.id ? 'page' : undefined}
              className={`rounded-full px-3.5 py-1.5 whitespace-nowrap shrink-0 transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-tether ${
                activeTab === item.id ? 'bg-paper text-[#12101c] font-semibold' : 'text-slate-300 hover:text-slate-50 hover:bg-slate-800/70'
              }`}
            >
              {item.label}
            </a>
          ))}
          <span className="mx-3 h-5 w-px bg-slate-700 shrink-0" aria-hidden="true" />
          <span className="sr-only">Tools for engineers and analysts:</span>
          {TOOLS.map((item) => (
            <a
              key={item.id}
              href={`#${item.slug}`}
              onClick={(e) => {
                e.preventDefault();
                setActiveTab(item.id);
              }}
              aria-current={activeTab === item.id ? 'page' : undefined}
              className={`rounded-full px-2.5 py-1.5 text-[13.5px] whitespace-nowrap shrink-0 transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-tether ${
                activeTab === item.id ? 'text-paper underline decoration-tether decoration-2 underline-offset-[6px]' : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              {item.label}
            </a>
          ))}
        </nav>

      </header>

      {/* Main Content Container */}
      <main id="main" className="flex-1 max-w-[1360px] w-full mx-auto px-6 py-8">
        {activeTab === 'story' && <StoryView onOpen={(t) => setActiveTab(t as TabId)} />}
        {activeTab === 'flow' && <TrafficFlowView />}
        {activeTab === 'protocols' && <ProtocolExplorerView />}
        {activeTab === 'deploy' && <DeployView />}
        {activeTab === 'strategy' && (
          <MarketStrategyView
            onNavigateTab={(tab) => setActiveTab(tab as TabId)}
            onInspectFile={handleInspectFile}
          />
        )}
        {activeTab === 'scale' && <ScaleSimulatorView />}
        {activeTab === 'token' && <TokenSecurityLabView />}
        {activeTab === 'failopen' && <FailOpenAuditorView />}
        {activeTab === 'corpus' && <ResearchCorpusView initialFilePath={inspectedFilePath} />}
      </main>

      {/* Quiet Editorial Footer */}
      <footer className="border-t border-slate-800/80 px-6 py-5 text-xs text-slate-400">
        <div className="max-w-[1360px] mx-auto flex flex-col sm:flex-row items-center justify-between gap-4">
          <div>
            {BRAND.name} {BRAND.product}: AI agent security gateway and research, phases 1–17. Every number on this site traces to
            research/evidence/README.md.
          </div>
          <div className="flex items-center gap-4">
            <button
              type="button"
              onClick={() => handleInspectFile('/deep-research-report.md')}
              className="hover:text-slate-200 transition-colors cursor-pointer"
            >
              Executive Summary Report
            </button>
            <span aria-hidden="true" className="text-slate-600">/</span>
            <button
              type="button"
              onClick={() => handleInspectFile('/security_gateway_product_roadmap_adr.md')}
              className="hover:text-slate-200 transition-colors cursor-pointer"
            >
              Gateway Product ADR
            </button>
            <span aria-hidden="true" className="text-slate-600">/</span>
            <button
              type="button"
              onClick={() =>
                handleInspectFile('/Phase_7_Final_Validation_Remediation_and_Research_Closure.md')
              }
              className="hover:text-slate-200 transition-colors cursor-pointer"
            >
              Phase 7 Closure Spec
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}

export default InternalApp;
