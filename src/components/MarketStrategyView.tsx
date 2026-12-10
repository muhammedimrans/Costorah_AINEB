import React, { useState } from 'react';
import {
  BUILD_STATUS_LABEL,
  BuildStatus,
  COMPETITOR_MATRIX,
  PHASE_SUMMARIES,
  UNIFIED_PRODUCT_PILLARS,
} from '../lib/researchData';
import { ArrowRight, CheckCircle2, CircleDashed, FlaskConical, ShieldAlert, Layers, Terminal } from 'lucide-react';

const STATUS_STYLE: Record<BuildStatus, string> = {
  BUILT_AND_TESTED: 'text-emerald-300 border-emerald-500/40 bg-emerald-500/10',
  LAB_ONLY: 'text-amber-300 border-amber-500/40 bg-amber-500/10',
  PLANNED: 'text-slate-300 border-slate-600 bg-slate-800/60',
};

const StatusIcon: React.FC<{ status: BuildStatus }> = ({ status }) =>
  status === 'BUILT_AND_TESTED' ? (
    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
  ) : status === 'LAB_ONLY' ? (
    <FlaskConical className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
  ) : (
    <CircleDashed className="w-3.5 h-3.5 text-slate-500 shrink-0 mt-0.5" aria-hidden="true" />
  );

interface MarketStrategyViewProps {
  onNavigateTab: (tab: 'strategy' | 'scale' | 'token' | 'failopen' | 'corpus') => void;
  onInspectFile: (filePath: string) => void;
}

export const MarketStrategyView: React.FC<MarketStrategyViewProps> = ({
  onNavigateTab,
  onInspectFile,
}) => {
  const [selectedVendorFilter, setSelectedVendorFilter] = useState<string>('ALL');
  const [selectedPhaseId, setSelectedPhaseId] = useState<string>('Phase 6 & 6B');

  const filteredCompetitors =
    selectedVendorFilter === 'ALL'
      ? COMPETITOR_MATRIX
      : COMPETITOR_MATRIX.filter((c) =>
          c.enforcementPlane.toLowerCase().includes(selectedVendorFilter.toLowerCase())
        );

  const activePhase =
    PHASE_SUMMARIES.find((p) => p.phaseId === selectedPhaseId) || PHASE_SUMMARIES[5];

  return (
    <div className="space-y-12">
      {/* Executive Answer Hero Split */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch border border-slate-800 bg-slate-900/50 rounded-xl p-8">
        <div className="lg:col-span-7 flex flex-col justify-between space-y-6">
          <div className="space-y-3">
            <div className="flex items-center gap-2 text-xs text-slate-400 font-mono tabular-nums">
              <span>Phases 1–13 + Gateway ADR</span>
              <span aria-hidden="true">·</span>
              <span>Decision: Protocol Closed / Reference Gateway Built (not production-ready)</span>
            </div>
            <h1
              className="text-3xl sm:text-4xl font-bold tracking-tight text-slate-50"
              style={{ textWrap: 'balance' }}
            >
              Do Not Build a New Network Protocol. Build the O(P) Policy-Class AI Security Gateway.
            </h1>
            <p className="text-base text-slate-300 leading-relaxed max-w-2xl">
              Across 7 research phases of empirical falsification (real Linux 6.18 eBPF, Envoy 1.31.0,
              OpenSSL Ed25519, HTTP/2 &amp; QUIC wire inspection) and your commercial API Gateway
              ADR, the verdict is unambiguous: a new L3/L4 protocol (<code className="text-sky-300">AIBP</code>)
              or generic &ldquo;AI Firewall&rdquo; is a dead end. The category-winning product merges your{' '}
              <strong className="text-white font-semibold">Customer-Hosted API Gateway ADR</strong>{' '}
              with the <strong className="text-white font-semibold">Phase 6B/7 Policy-Class &amp; Fail-Closed eBPF Engine</strong>.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 pt-2">
            <button
              type="button"
              onClick={() => onNavigateTab('token')}
              className="px-3.5 py-2 text-xs font-semibold bg-sky-500 hover:bg-sky-400 text-slate-950 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>Test Phase 7 Ed25519 &amp; 24 Attacks</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => onNavigateTab('failopen')}
              className="px-3.5 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Audit the 6 Silent Fail-Opens
            </button>
            <button
              type="button"
              onClick={() => onNavigateTab('scale')}
              className="px-3.5 py-2 text-xs font-medium bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Simulate 1M-Agent O(P) Scaling
            </button>
          </div>
        </div>

        {/* Right Column: What Died vs What Wins */}
        <div className="lg:col-span-5 flex flex-col justify-between border border-slate-800 bg-slate-950/80 rounded-lg p-6 space-y-5">
          <div>
            <h2 className="text-sm font-semibold text-slate-200">
              Empirical Synthesis: What Falsification Eliminated vs. What Wins
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Derived directly from <code className="text-slate-300">PHASE1_REPORT.md</code> through{' '}
              <code className="text-slate-300">Phase_7_Final_Validation.md</code>
            </p>
          </div>

          <div className="space-y-4 text-xs">
            <div className="pb-3 border-b border-slate-800/80">
              <div className="flex items-center justify-between text-rose-400 font-medium">
                <span>1. Abandon: Socket Cookie as Session Anchor (Phase 2)</span>
                <span className="font-mono">FALSIFIED</span>
              </div>
              <p className="text-slate-400 mt-1">
                Python/Node LLM SDKs pool HTTP/2 connections: 4 human-delegated sessions share 1 socket cookie, and{' '}
                <code>SCM_RIGHTS</code> passes socket identity across processes.
              </p>
            </div>

            <div className="pb-3 border-b border-slate-800/80">
              <div className="flex items-center justify-between text-rose-400 font-medium">
                <span>2. Abandon: Per-Process Kernel SPIFFE Alone (Phase 1 &amp; 2)</span>
                <span className="font-mono">COMMODITIZED</span>
              </div>
              <p className="text-slate-400 mt-1">
                Riptides Labs already ships kernel-level per-process SPIFFE + kTLS, and stock SPIRE fails on co-resident processes (empty selector intersection).
              </p>
            </div>

            <div>
              <div className="flex items-center justify-between text-emerald-400 font-medium">
                <span>3. Build: Identity-Signed O(P) Policy-Class Gateway (Phase 6B/7)</span>
                <span className="font-mono">UNCLAIMED MOAT</span>
              </div>
              <p className="text-slate-300 mt-1">
                Bake <code>policy_class</code> + <code>act.human</code> into Identity-Service-Signed Ed25519 tokens. Collapses 1,000,000 agents into 40–1,761 routes (52 MB RAM, 0.25s startup) with <code>(cgroup_id, daddr, dport)</code> eBPF enforcement.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Full-Width 4-Column Quantitative Proof Strip */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="border border-slate-800 bg-slate-900/40 rounded-lg p-5">
          <div className="text-xs text-slate-400">1M-Agent Envoy Route State (Phase 6)</div>
          <div className="text-2xl font-bold text-slate-50 font-mono tabular-nums mt-1">
            1.6 KB <span className="text-sm font-normal text-slate-400">vs 163 MB</span>
          </div>
          <div className="text-xs text-emerald-400 font-mono tabular-nums mt-2">
            52 MB RSS · 0.25s startup · 0.49ms p50
          </div>
        </div>

        <div className="border border-slate-800 bg-slate-900/40 rounded-lg p-5">
          <div className="text-xs text-slate-400">Kernel eBPF Verdict Map @ 10M Rules (Phase 6B lab)</div>
          <div className="text-2xl font-bold text-slate-50 font-mono tabular-nums mt-1">
            1.73 µs <span className="text-sm font-normal text-slate-400">p50 lookup</span>
          </div>
          <div className="text-xs text-sky-400 font-mono tabular-nums mt-2">
            331,715 updates/s · Key: (id, daddr, dport)
          </div>
          <div className="text-[11px] text-slate-500 font-mono tabular-nums mt-1">
            Old prealloc map. Phase 9 re-measured 72–445 ns per lookup.
          </div>
        </div>

        <div className="border border-slate-800 bg-slate-900/40 rounded-lg p-5">
          <div className="text-xs text-slate-400">Native C Ed25519 + SHA-256 Capacity (Phase 6B lab)</div>
          <div className="text-2xl font-bold text-slate-50 font-mono tabular-nums mt-1">
            9,189 <span className="text-sm font-normal text-slate-400">verify/s/core</span>
          </div>
          <div className="text-xs text-slate-300 font-mono tabular-nums mt-2">
            11 cores @ 100K RPS · 98.0% curve math
          </div>
        </div>

        <div className="border border-slate-800 bg-slate-900/40 rounded-lg p-5">
          <div className="text-xs text-slate-400">Silent Fail-Opens &amp; Revocation Bound</div>
          <div className="text-2xl font-bold text-slate-50 font-mono tabular-nums mt-1">
            6 Found <span className="text-sm font-normal text-slate-400">/ about 4 ms revoke p50</span>
          </div>
          <div className="text-xs text-amber-400 font-mono tabular-nums mt-2">
            24/24 Phase 7 attacks blocked (0 leak)
          </div>
          <div className="text-[11px] text-slate-500 font-mono tabular-nums mt-1">
            Revoke to open connection closed, 6,000 connections, one host over loopback.
          </div>
        </div>
      </section>

      {/* Section 2: How to Merge Your Two Tracks Into One Market-Challenging Product */}
      <section className="space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <h2 className="text-2xl font-bold text-slate-100">
              01. The Unified Product Strategy: Merging Your Two Repository Tracks
            </h2>
            <p className="text-sm text-slate-400 mt-1">
              Your repository contains two separate tracks: <code className="text-slate-300">security_gateway_product_roadmap_adr.md</code> (APISIX/Coraza Web &amp; API Gateway) and <code className="text-slate-300">Phase 1–13 AI Agent Research &amp; Build</code>. Unifying them solves both customer acquisition and deep technical defensibility.
            </p>
            <p className="text-xs text-slate-400 mt-2 leading-relaxed">
              <span className="text-emerald-300">Built and tested</span>: code and tests are in{' '}
              <code className="text-slate-300">phase17/aineb-token.zip</code> and{' '}
              <code className="text-slate-300">evidence/reproduce.sh</code> re-runs them.{' '}
              <span className="text-amber-300">Lab only</span>: measured once in a research script or on one lab VM.{' '}
              <span className="text-slate-300">Planned</span>: not built yet. Everything was measured on one host over
              loopback; nothing here is production-ready.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onInspectFile('/security_gateway_product_roadmap_adr.md')}
            className="text-xs font-mono text-sky-400 hover:text-sky-300 underline underline-offset-4 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Inspect security_gateway_product_roadmap_adr.md
          </button>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {UNIFIED_PRODUCT_PILLARS.map((pillar) => (
            <div
              key={pillar.id}
              className="border border-slate-800 bg-slate-900/30 rounded-xl p-6 flex flex-col justify-between space-y-5"
            >
              <div className="space-y-3">
                <div className="flex items-center justify-between text-xs font-mono text-sky-400">
                  <span>PILLAR {pillar.number}</span>
                  <span>
                    {pillar.capabilities.filter((c) => c.status === 'BUILT_AND_TESTED').length} of{' '}
                    {pillar.capabilities.length} BUILT AND TESTED
                  </span>
                </div>
                <h3 className="text-lg font-bold text-slate-100">{pillar.title}</h3>
                <p className="text-xs text-slate-400 leading-relaxed">{pillar.subtitle}</p>
                <div className="pt-2 border-t border-slate-800/80">
                  <div className="text-xs font-semibold text-slate-300">Customer Pain Solved</div>
                  <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                    {pillar.customerPainSolved}
                  </p>
                </div>
              </div>

              <div className="space-y-3 pt-3 border-t border-slate-800/80">
                <div className="text-xs font-semibold text-slate-300">Core Product Capabilities</div>
                <ul className="space-y-2 text-xs text-slate-300">
                  {pillar.capabilities.map((cap, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <StatusIcon status={cap.status} />
                      <span>
                        <span
                          className={`inline-block mr-1.5 px-1.5 py-px rounded border text-[10px] font-mono uppercase tracking-wide ${STATUS_STYLE[cap.status]}`}
                        >
                          {BUILD_STATUS_LABEL[cap.status]}
                        </span>
                        {cap.text}
                        {cap.evidence && (
                          <span className="block mt-0.5 text-[11px] font-mono text-slate-500">
                            Evidence: {cap.evidence}
                          </span>
                        )}
                      </span>
                    </li>
                  ))}
                </ul>
                <div className="pt-2 text-[11px] font-mono text-slate-400">
                  Proof: {pillar.researchProof}
                </div>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Section 3: Competitive Market Matrix */}
      <section className="space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold text-slate-100">
              02. Competitive Gap Matrix &amp; How We Challenge Incumbents
            </h2>
            <p className="text-sm text-slate-400 mt-1">
              Honest evidence classification per Phase 7 Section 17 (DEMONSTRATED vs SUPPORTED vs INFERRED) and where AegisClass wins.
            </p>
          </div>

          {/* Interactive filter controls */}
          <div className="flex items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg self-start">
            {[
              { id: 'ALL', label: 'All Competitors (6)' },
              { id: 'Kernel', label: 'Kernel / eBPF' },
              { id: 'L7', label: 'L7 Proxy / Cloud' },
            ].map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setSelectedVendorFilter(tab.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  selectedVendorFilter === tab.id
                    ? 'bg-sky-500 text-slate-950 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto border border-slate-800 rounded-xl bg-slate-900/30">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-xs font-mono text-slate-400 bg-slate-950/60">
                <th className="py-3.5 px-4">Vendor / Product</th>
                <th className="py-3.5 px-4">Enforcement &amp; Granularity</th>
                <th className="py-3.5 px-4">Data-Plane Scaling</th>
                <th className="py-3.5 px-4">Evidence Class</th>
                <th className="py-3.5 px-4">Our Wedge &amp; Technical Advantage</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 text-xs">
              {filteredCompetitors.map((comp) => (
                <tr key={comp.vendor} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-4 px-4 align-top">
                    <div className="font-semibold text-slate-100">{comp.vendor}</div>
                    <div className="text-slate-400 mt-0.5">{comp.product}</div>
                  </td>
                  <td className="py-4 px-4 align-top max-w-xs">
                    <div className="text-slate-200 font-medium">{comp.enforcementPlane}</div>
                    <div className="text-slate-400 mt-1">{comp.identityGranularity}</div>
                  </td>
                  <td className="py-4 px-4 align-top font-mono text-slate-300 max-w-[200px]">
                    {comp.dataPlaneScaling}
                  </td>
                  <td className="py-4 px-4 align-top font-mono">
                    <span
                      className={
                        comp.evidenceClass === 'DEMONSTRATED'
                          ? 'text-emerald-400'
                          : comp.evidenceClass === 'SUPPORTED'
                          ? 'text-sky-400'
                          : 'text-amber-400'
                      }
                    >
                      {comp.evidenceClass}
                    </span>
                  </td>
                  <td className="py-4 px-4 align-top text-slate-300 max-w-md leading-relaxed">
                    {comp.ourWedgeAgainstThem}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Section 4: Phase-by-Phase Falsification & Discovery Timeline */}
      <section className="space-y-5">
        <div className="border-b border-slate-800 pb-4">
          <h2 className="text-2xl font-bold text-slate-100">
            03. Deep File-by-File Research Progression (Phases 1–13)
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Select any research phase below to inspect what was tested, what was falsified, and how it shapes the commercial product.
          </p>
        </div>

        {/* Phase selector buttons */}
        <div className="flex flex-wrap items-center gap-2">
          {PHASE_SUMMARIES.map((phase) => (
            <button
              key={phase.phaseId}
              type="button"
              onClick={() => setSelectedPhaseId(phase.phaseId)}
              className={`px-3.5 py-2 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                selectedPhaseId === phase.phaseId
                  ? 'bg-sky-500/15 border-sky-400 text-sky-300 font-semibold'
                  : 'bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700'
              }`}
            >
              {phase.phaseId}
            </button>
          ))}
        </div>

        {/* Selected Phase Detail Panel */}
        <div className="border border-slate-800 bg-slate-900/40 rounded-xl p-6 space-y-6">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800 pb-4">
            <div>
              <div className="text-xs font-mono text-sky-400">
                {activePhase.phaseId} · Executed {activePhase.date}
              </div>
              <h3 className="text-xl font-bold text-slate-100 mt-1">{activePhase.title}</h3>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {activePhase.files.map((file) => (
                <button
                  key={file}
                  type="button"
                  onClick={() => onInspectFile(file)}
                  className="px-2.5 py-1.5 text-xs font-mono bg-slate-950 hover:bg-slate-800 text-sky-300 border border-slate-800 rounded-md transition-colors inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Terminal className="w-3 h-3" />
                  <span>{file.split('/').pop()}</span>
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="space-y-4">
              <div>
                <div className="text-xs font-semibold text-slate-400">Core Research Question</div>
                <p className="text-sm text-slate-200 mt-1 leading-relaxed">
                  {activePhase.coreQuestion}
                </p>
              </div>
              <div>
                <div className="text-xs font-semibold text-emerald-400">Empirical Verdict</div>
                <p className="text-sm text-slate-200 mt-1 leading-relaxed">
                  {activePhase.headlineVerdict}
                </p>
              </div>
              <div>
                <div className="text-xs font-semibold text-rose-400">What Was Falsified</div>
                <p className="text-xs text-slate-300 mt-1 leading-relaxed">
                  {activePhase.whatWasFalsified}
                </p>
              </div>
            </div>

            <div className="space-y-4 border border-slate-800/90 bg-slate-950/60 rounded-lg p-5">
              <div>
                <div className="text-xs font-semibold text-slate-300">
                  Measured Lab Metrics &amp; Artifacts
                </div>
                <ul className="space-y-2 mt-2 text-xs font-mono text-slate-300">
                  {activePhase.keyMetrics.map((m, i) => (
                    <li key={i} className="flex items-start gap-2">
                      <Layers className="w-3.5 h-3.5 text-sky-400 shrink-0 mt-0.5" />
                      <span>{m}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="pt-4 border-t border-slate-800">
                <div className="text-xs font-semibold text-sky-400 flex items-center gap-1.5">
                  <ShieldAlert className="w-3.5 h-3.5" />
                  <span>Commercial Product Implication</span>
                </div>
                <p className="text-xs text-slate-200 mt-1.5 leading-relaxed">
                  {activePhase.productImplication}
                </p>
              </div>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
};
