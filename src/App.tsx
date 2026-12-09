import React, { useState } from 'react';
import { MarketStrategyView } from './components/MarketStrategyView';
import { ScaleSimulatorView } from './components/ScaleSimulatorView';
import { TokenSecurityLabView } from './components/TokenSecurityLabView';
import { FailOpenAuditorView } from './components/FailOpenAuditorView';
import { ResearchCorpusView } from './components/ResearchCorpusView';

type TabId = 'strategy' | 'scale' | 'token' | 'failopen' | 'corpus';

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>('strategy');
  const [inspectedFilePath, setInspectedFilePath] = useState<string>('/deep-research-report.md');

  const handleInspectFile = (filePath: string) => {
    setInspectedFilePath(filePath);
    setActiveTab('corpus');
  };

  return (
    <div className="min-h-screen flex flex-col bg-slate-950 text-slate-100">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="flex items-center justify-between gap-8 px-6 py-4 border-b border-slate-800 bg-slate-950/90 sticky top-0 z-30">
        {/* Zone 1: Single text element wordmark */}
        <a
          href="#top"
          onClick={(e) => {
            e.preventDefault();
            setActiveTab('strategy');
          }}
          className="text-lg font-bold tracking-tight text-slate-50 whitespace-nowrap shrink-0"
        >
          AegisClass
        </a>

        {/* Zone 2: 5 concise single-line text navigation links */}
        <nav
          aria-label="Primary Navigation"
          className="flex items-center gap-6 text-sm font-medium text-slate-400 overflow-x-auto"
        >
          {[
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

        {/* Zone 3: 1 primary action */}
        <div className="flex items-center shrink-0">
          <button
            type="button"
            onClick={() => setActiveTab('token')}
            className="px-4 py-2 text-xs font-semibold text-slate-950 bg-sky-400 hover:bg-sky-300 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Run Phase 7 Audit
          </button>
        </div>
      </header>

      {/* Main Content Container */}
      <main className="flex-1 max-w-[1360px] w-full mx-auto px-6 py-8">
        {activeTab === 'strategy' && (
          <MarketStrategyView
            onNavigateTab={(tab) => setActiveTab(tab)}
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
            AegisClass AI Agent Security Gateway &amp; Research Control Plane · Phases 1–13 &amp;
            Commercial Gateway ADR · Evidence: /evidence/README.md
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
