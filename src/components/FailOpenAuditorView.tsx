import React, { useState, useMemo } from 'react';
import { evaluateFailOpenAudit, FailOpenConfigState } from '../lib/policyEngine';
import { ShieldAlert, ShieldCheck, Check, AlertTriangle } from 'lucide-react';

export const FailOpenAuditorView: React.FC = () => {
  const [configState, setConfigState] = useState<FailOpenConfigState>({
    clearRouteCache: true,
    rdsAtomicRename: true,
    identityServiceSignedTokens: true,
    maxStalenessDeadlineSec: 5,
    ebpfCompositeKey: true,
    policyClassClusterRouting: true,
  });

  const [revocationScenario, setRevocationScenario] = useState<string>('partition_with_5s_deadline');
  const [revocationSimResult, setRevocationSimResult] = useState<{
    scenario: string;
    maxStaleAllowWindowMs: number;
    meetsPhase7Target: boolean;
    summary: string;
    gateways: Array<{ id: string; syncMs: number | null; status: string; enforcementAction: string }>;
  } | null>(null);

  const auditResult = useMemo(() => evaluateFailOpenAudit(configState), [configState]);

  const handleRunRevocationSim = async (scenario: string) => {
    setRevocationScenario(scenario);
    const res = await fetch('/api/revocation/simulate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        scenario,
        maxStalenessDeadlineSec: configState.maxStalenessDeadlineSec || 5,
        tokenTtlSec: 60,
      }),
    });
    if (res.ok) {
      setRevocationSimResult(await res.json());
    }
  };

  React.useEffect(() => {
    handleRunRevocationSim('partition_with_5s_deadline');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleToggleAllSafe = () => {
    setConfigState({
      clearRouteCache: true,
      rdsAtomicRename: true,
      identityServiceSignedTokens: true,
      maxStalenessDeadlineSec: 5,
      ebpfCompositeKey: true,
      policyClassClusterRouting: true,
    });
  };

  const handleSimulateStockDefaults = () => {
    setConfigState({
      clearRouteCache: false,
      rdsAtomicRename: false,
      identityServiceSignedTokens: false,
      maxStalenessDeadlineSec: 0,
      ebpfCompositeKey: false,
      policyClassClusterRouting: false,
    });
  };

  return (
    <div className="space-y-10">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <div className="text-xs font-mono text-sky-400">
            Phases 4, 4B, 5, 6B &amp; 7 Empirical Defect Catalog · Product Pillar 03
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold text-slate-50 mt-1">
            The 6 Silent Fail-Opens &amp; Multi-Gateway Revocation Auditor
          </h1>
          <p className="text-sm text-slate-400 mt-1 max-w-3xl">
            Every one of these six misconfigurations was reproduced in lab experiments where
            unauthorized or revoked AI agents received <code className="text-rose-300">HTTP 200 OK</code>{' '}
            with zero error messages in Envoy or kernel logs. Toggle each guardrail below to inspect
            the failure symptom and generated fail-closed configuration.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleSimulateStockDefaults}
            className="px-3.5 py-2 text-xs font-medium bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30 rounded-lg transition-colors cursor-pointer"
          >
            Simulate Naive Stock Config (6 Fail-Opens)
          </button>
          <button
            type="button"
            onClick={handleToggleAllSafe}
            className="px-3.5 py-2 text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950 rounded-lg transition-colors cursor-pointer"
          >
            Apply All Phase 7 Hardened Fixes
          </button>
        </div>
      </div>

      {/* Audit Status Banner */}
      <div
        className={`border rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
          auditResult.overallSafe
            ? 'border-emerald-800/80 bg-emerald-950/20'
            : 'border-rose-800/80 bg-rose-950/25'
        }`}
      >
        <div className="flex items-start gap-3">
          {auditResult.overallSafe ? (
            <ShieldCheck className="w-6 h-6 text-emerald-400 shrink-0 mt-0.5" />
          ) : (
            <ShieldAlert className="w-6 h-6 text-rose-400 shrink-0 mt-0.5" />
          )}
          <div>
            <div className="text-base font-bold text-slate-100">
              {auditResult.overallSafe
                ? 'FAIL-CLOSED VERIFIED: All 6 Silent Fail-Open Modes Mitigated'
                : `FAIL-OPEN DETECTED: ${auditResult.vulnerableCount} of 6 Silent Authorization Bypasses Active`}
            </div>
            <p className="text-xs text-slate-300 mt-0.5">
              {auditResult.overallSafe
                ? 'Envoy ext_authz clears route cache, RDS updates atomically in 3ms, tokens are Identity-Service-Signed, eBPF keys on (cgroup_id, daddr, dport), and partitioned gateways fail closed in <=5.0s.'
                : 'Warning: Active fail-open modes allow high-risk or revoked agents to bypass isolation or forge delegation while returning HTTP 200.'}
            </p>
          </div>
        </div>
        <div className="text-xs font-mono tabular-nums shrink-0">
          <span className="text-emerald-400">{auditResult.verifiedCount} Verified</span>
          <span className="text-slate-500 mx-2">/</span>
          <span className="text-rose-400">{auditResult.vulnerableCount} Vulnerable</span>
        </div>
      </div>

      {/* Interactive Toggle Cards for the 6 Silent Fail-Opens */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {auditResult.findings.map((finding) => {
          const isSafe = finding.status === 'FAIL_CLOSED_VERIFIED';

          const toggleFinding = () => {
            if (finding.id === 'FO-01') {
              setConfigState((p) => ({ ...p, clearRouteCache: !p.clearRouteCache }));
            } else if (finding.id === 'FO-02') {
              setConfigState((p) => ({ ...p, rdsAtomicRename: !p.rdsAtomicRename }));
            } else if (finding.id === 'FO-03') {
              setConfigState((p) => ({
                ...p,
                identityServiceSignedTokens: !p.identityServiceSignedTokens,
              }));
            } else if (finding.id === 'FO-04') {
              setConfigState((p) => ({
                ...p,
                maxStalenessDeadlineSec: p.maxStalenessDeadlineSec === 5 ? 0 : 5,
              }));
            } else if (finding.id === 'FO-05') {
              setConfigState((p) => ({ ...p, ebpfCompositeKey: !p.ebpfCompositeKey }));
            } else if (finding.id === 'FO-06') {
              setConfigState((p) => ({
                ...p,
                policyClassClusterRouting: !p.policyClassClusterRouting,
              }));
            }
          };

          return (
            <div
              key={finding.id}
              className="border border-slate-800 bg-slate-900/40 rounded-xl p-6 flex flex-col justify-between space-y-4"
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2 text-xs font-mono">
                  <span className="text-slate-400">
                    {finding.id} · {finding.phaseDiscovered} · {finding.severity}
                  </span>
                  <span className={isSafe ? 'text-emerald-400 font-semibold' : 'text-rose-400 font-bold'}>
                    {isSafe ? 'FAIL-CLOSED' : 'SILENT FAIL-OPEN'}
                  </span>
                </div>
                <h3 className="text-base font-bold text-slate-100">{finding.title}</h3>
                <p className="text-xs text-slate-300 leading-relaxed">
                  <strong className="text-slate-200">Silent Symptom:</strong> {finding.silentSymptom}
                </p>
                <p className="text-xs text-slate-400 leading-relaxed">
                  <strong className="text-slate-300">Root Cause:</strong> {finding.rootCause}
                </p>
              </div>

              <div className="pt-3 border-t border-slate-800/80 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <code className="text-[11px] font-mono text-sky-300 bg-slate-950 px-2.5 py-1.5 rounded border border-slate-800">
                  {finding.remediationConfig}
                </code>
                <button
                  type="button"
                  onClick={toggleFinding}
                  className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer ${
                    isSafe
                      ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25'
                      : 'bg-rose-500/20 border-rose-500/40 text-rose-300 hover:bg-rose-500/30'
                  }`}
                >
                  {isSafe ? (
                    <>
                      <Check className="w-3.5 h-3.5" />
                      <span>Guardrail Active</span>
                    </>
                  ) : (
                    <>
                      <AlertTriangle className="w-3.5 h-3.5" />
                      <span>Enable Fix</span>
                    </>
                  )}
                </button>
              </div>
            </div>
          );
        })}
      </div>

      {/* Multi-Gateway Revocation & Partition Simulator (Phase 7 RQ-P7-03 & RQ-P7-07) */}
      <section className="border border-slate-800 bg-slate-900/30 rounded-xl p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <div className="text-xs font-mono text-sky-400">
              Phase 7 RQ-P7-03 &amp; RQ-P7-07 Multi-Gateway Consistency Lab
            </div>
            <h2 className="text-xl font-bold text-slate-100 mt-1">
              3-Gateway Revocation &amp; Network Partition Stale-Allow Simulator
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Test what happens across GW1, GW2, and GW3 when an agent is revoked during an in-place
              RDS write, a control-plane partition without a deadline, or with our 5-second
              max-staleness cutoff.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {[
              { id: 'normal_atomic_rds', label: '1. Healthy Atomic RDS (4.6ms)' },
              { id: 'inplace_rds_bug', label: '2. In-Place RDS Bug (Fail-Open)' },
              { id: 'partition_no_deadline', label: '3. GW3 Partition (No Deadline)' },
              { id: 'partition_with_5s_deadline', label: '4. GW3 Partition (5s Deadline Fix)' },
            ].map((btn) => (
              <button
                key={btn.id}
                type="button"
                onClick={() => handleRunRevocationSim(btn.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  revocationScenario === btn.id
                    ? 'bg-sky-500 text-slate-950 border-sky-400 font-semibold'
                    : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
                }`}
              >
                {btn.label}
              </button>
            ))}
          </div>
        </div>

        {revocationSimResult && (
          <div className="space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
              <span className="text-slate-200 font-medium">{revocationSimResult.summary}</span>
              <span
                className={`font-mono font-bold shrink-0 ${
                  revocationSimResult.meetsPhase7Target ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                Max Stale-Allow Window: {revocationSimResult.maxStaleAllowWindowMs} ms (
                {revocationSimResult.meetsPhase7Target ? 'PASS <= 5000ms' : 'FAIL > 5000ms'})
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {revocationSimResult.gateways.map((gw) => (
                <div
                  key={gw.id}
                  className="border border-slate-800 bg-slate-950/70 rounded-lg p-4 space-y-2 font-mono text-xs"
                >
                  <div className="font-sans font-bold text-slate-100">{gw.id}</div>
                  <div className="text-slate-400">
                    State: <span className="text-sky-300">{gw.status}</span>
                  </div>
                  <div className="text-slate-400">
                    Sync Latency:{' '}
                    <span className="text-slate-200">
                      {gw.syncMs !== null ? `${gw.syncMs} ms` : 'UNREACHABLE'}
                    </span>
                  </div>
                  <div
                    className={
                      gw.enforcementAction.includes('ALLOW')
                        ? 'text-rose-400 font-semibold'
                        : 'text-emerald-400 font-semibold'
                    }
                  >
                    {gw.enforcementAction}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>
    </div>
  );
};
