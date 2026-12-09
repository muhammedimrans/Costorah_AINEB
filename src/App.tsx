import React, { useEffect, useState } from 'react';
import { MarketStrategyView } from './components/MarketStrategyView';
import { ScaleSimulatorView } from './components/ScaleSimulatorView';
import { TokenSecurityLabView } from './components/TokenSecurityLabView';
import { FailOpenAuditorView } from './components/FailOpenAuditorView';
import { ResearchCorpusView } from './components/ResearchCorpusView';
import { TrafficFlowView } from './components/TrafficFlowView';
import { ProtocolExplorerView } from './components/ProtocolExplorerView';
import { DeployView } from './components/DeployView';
import { Logo, BRAND } from './components/Logo';

type TabId = 'flow' | 'protocols' | 'deploy' | 'strategy' | 'scale' | 'token' | 'failopen' | 'corpus';

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>('flow');
  useEffect(() => {
    window.scrollTo({ top: 0 });
  }, [activeTab]);
  const [inspectedFilePath, setInspectedFilePath] = useState<string>('/deep-research-report.md');

  const handleInspectFile = (filePath: string) => {
    setInspectedFilePath(filePath);
    setActiveTab('corpus');
  };

  return (
    <div className="min-h-screen flex flex-col bg-[#0b1424] text-slate-100">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="flex items-center gap-8 px-6 py-3.5 border-b border-line bg-[#0b1424]/90 backdrop-blur sticky top-0 z-30">
        {/* Zone 1: Single text element wordmark */}
        <a
          href="#top"
          onClick={(e) => {
            e.preventDefault();
            setActiveTab('flow');
          }}
          aria-label={`${BRAND.name} ${BRAND.product}: home`}
          className="whitespace-nowrap shrink-0 rounded-md focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-tether"
        >
          <Logo />
        </a>

        {/* Zone 2: 5 concise single-line text navigation links */}
        <nav
          aria-label="Primary Navigation"
          className="flex items-center gap-6 text-sm font-medium text-slate-400 overflow-x-auto"
        >
          {[
            { id: 'flow', label: 'Traffic flow' },
            { id: 'protocols', label: 'Protocols' },
            { id: 'deploy', label: 'Deploy' },
            { id: 'strategy', label: 'Market Strategy' },
            { id: 'scale', label: 'O(P) Scale & eBPF' },
            { id: 'token', label: 'Ed25519 Token Lab' },
            { id: 'failopen', label: 'Fail-Open Auditor' },
            { id: 'corpus', label: 'Research Corpus' },
          ].map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setActiveTab(item.id as TabId)}
              className={`py-1 transition-colors whitespace-nowrap shrink-0 cursor-pointer border-b-2 ${
                activeTab === item.id
                  ? 'text-slate-50 border-sky-400 font-semibold'
                  : 'text-slate-400 border-transparent hover:text-slate-200'
              }`}
            >
              {item.label}
            </button>
          ))}
        </nav>

      </header>

      {/* Main Content Container */}
      <main className="flex-1 max-w-[1360px] w-full mx-auto px-6 py-8">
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
            {BRAND.name} {BRAND.product}: AI agent security gateway and research, Phases 1–13. Every number traces to
            /evidence/README.md.
          </div>
          <div className="flex items-center gap-4">
            <button
              type="button"
              onClick={() => handleInspectFile('/deep-research-report.md')}
              className="hover:text-slate-200 transition-colors cursor-pointer"
            >
              Executive Summary Report
            </button>
            <span aria-hidden="true">·</span>
            <button
              type="button"
              onClick={() => handleInspectFile('/security_gateway_product_roadmap_adr.md')}
              className="hover:text-slate-200 transition-colors cursor-pointer"
            >
              Gateway Product ADR
            </button>
            <span aria-hidden="true">·</span>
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

export default App;
