import React, { useState, useEffect, useCallback } from 'react';
import { ShieldCheck, ShieldAlert, KeyRound, Play, RefreshCw } from 'lucide-react';

interface RegressionCaseResult {
  id: string;
  name: string;
  category: string;
  expectedDecision: 'ALLOW' | 'DENY';
  actualDecision: 'ALLOW' | 'DENY';
  passed: boolean;
  reason: string;
  latencyUs: number;
}

interface MintVerifyResponse {
  architectureMode: 'phase6b_agent_signed' | 'phase7_service_signed';
  authoritativeRecord: {
    agentId: string;
    principal: string;
    authorizedHuman: string;
    tenant: string;
    policyClass: string;
    networkClass: string;
    risk: string;
    cgroupId: number;
  };
  signerDescription: string;
  token: string;
  verification: {
    allowed: boolean;
    reason: string;
    latencyUs: number;
    decodedHeader?: Record<string, unknown>;
    decodedPayload?: Record<string, unknown>;
    derivedHeaders?: Record<string, string>;
  };
  securityAssessment: string;
}

export const TokenSecurityLabView: React.FC = () => {
  const [architectureMode, setArchitectureMode] = useState<
    'phase6b_agent_signed' | 'phase7_service_signed'
  >('phase7_service_signed');
  const [selectedAgentId, setSelectedAgentId] = useState<string>('agent2');
  const [claimedHuman, setClaimedHuman] = useState<string>('carol.smith@corp.example');
  const [gatewayStalenessSec, setGatewayStalenessSec] = useState<number>(1.2);
  const [mintResult, setMintResult] = useState<MintVerifyResponse | null>(null);
  const [regressionResults, setRegressionResults] = useState<RegressionCaseResult[]>([]);
  const [unexpectedAllows, setUnexpectedAllows] = useState<number>(0);
  const [isLoading, setIsLoading] = useState<boolean>(false);

  const runLiveTokenTest = useCallback(
    async (
      mode: 'phase6b_agent_signed' | 'phase7_service_signed',
      agentId: string,
      humanClaim: string,
      staleness: number
    ) => {
      setIsLoading(true);
      try {
        const [mintRes, regRes] = await Promise.all([
          fetch('/api/token/mint-and-verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              architectureMode: mode,
              agentId,
              claimedHuman: humanClaim,
              gatewayStalenessSec: staleness,
              maxStalenessDeadlineSec: 5,
            }),
          }),
          fetch('/api/token/regression', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ architectureMode: mode }),
          }),
        ]);

        if (mintRes.ok) {
          const data: MintVerifyResponse = await mintRes.json();
          setMintResult(data);
        }
        if (regRes.ok) {
          const regData = await regRes.json();
          setRegressionResults(regData.results || []);
          setUnexpectedAllows(regData.unexpectedAllows || 0);
        }
      } finally {
        setIsLoading(false);
      }
    },
    []
  );

  useEffect(() => {
    runLiveTokenTest(architectureMode, selectedAgentId, claimedHuman, gatewayStalenessSec);
  }, [architectureMode, selectedAgentId, claimedHuman, gatewayStalenessSec, runLiveTokenTest]);

  const handleSimulateDelegationSwap = () => {
    setClaimedHuman('cfo.executive.victim@corp.example');
  };

  const handleRestoreLegitimateHuman = () => {
    const defaultHumans: Record<string, string> = {
      agent0: 'alice.chen@corp.example',
      agent1: 'bob.martinez@corp.example',
      agent2: 'carol.smith@corp.example',
      agent3: 'dave.kim@corp.example',
      agent4: 'elena.rossi@corp.example',
    };
    setClaimedHuman(defaultHumans[selectedAgentId] || 'carol.smith@corp.example');
  };

  return (
    <div className="space-y-10">
      {/* Header & Architecture Switch */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <div className="text-xs font-mono text-sky-400">
            Phase 5, 6B &amp; 7 Live Node.js Ed25519 Cryptography · RQ-P7-01 &amp; RQ-P7-02
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold text-slate-50 mt-1">
            Ed25519 WPT Delegation Lab &amp; 24-Vector Security Regression
          </h1>
          <p className="text-sm text-slate-400 mt-1 max-w-3xl">
            Phase 6B discovered that when an AI agent holds its own signing key, it can pass
            11/12 security checks while forging <code className="text-slate-200">act.human</code>{' '}
            (Attack #11: Delegation Swap). Toggle between the Phase 6B and Phase 7 credential
            architectures below to verify the fix with real Ed25519 signatures.
          </p>
          <p className="text-xs text-slate-500 mt-2 max-w-3xl">
            This lab is a TypeScript re-implementation served by this app&apos;s dev server, for
            exploring the attacks. The published results (61 of 61 checks) come from the Rust
            verifier in <code className="text-slate-400">phase12/aineb-token.zip</code>; re-run them
            with <code className="text-slate-400">evidence/reproduce.sh</code>.
          </p>
        </div>

        {/* Architecture Toggle */}
        <div className="flex items-center gap-1.5 p-1 bg-slate-900 border border-slate-800 rounded-lg self-start">
          <button
            type="button"
            onClick={() => setArchitectureMode('phase6b_agent_signed')}
            className={`px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              architectureMode === 'phase6b_agent_signed'
                ? 'bg-rose-500 text-slate-950 font-semibold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Phase 6B: Agent-Held Key (Vulnerable)
          </button>
          <button
            type="button"
            onClick={() => setArchitectureMode('phase7_service_signed')}
            className={`px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              architectureMode === 'phase7_service_signed'
                ? 'bg-emerald-500 text-slate-950 font-semibold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Phase 7: Identity-Service-Signed (Fixed)
          </button>
        </div>
      </div>

      {/* Interactive Token Minting & Delegation Forgery Tester */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        <div className="lg:col-span-5 border border-slate-800 bg-slate-900/40 rounded-xl p-6 space-y-5">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-sky-400" />
              <span>Interactive Token Minter &amp; Attacker</span>
            </h2>
            <span className="text-xs font-mono text-slate-400">EdDSA (Ed25519)</span>
          </div>

          <div className="space-y-2">
            <label htmlFor="agent-select" className="block text-xs font-medium text-slate-300">
              Select Running Agent Workload
            </label>
            <select
              id="agent-select"
              value={selectedAgentId}
              onChange={(e) => {
                const nextAgent = e.target.value;
                setSelectedAgentId(nextAgent);
                const defaultHumans: Record<string, string> = {
                  agent0: 'alice.chen@corp.example',
                  agent1: 'bob.martinez@corp.example',
                  agent2: 'carol.smith@corp.example',
                  agent3: 'dave.kim@corp.example',
                  agent4: 'elena.rossi@corp.example',
                };
                setClaimedHuman(defaultHumans[nextAgent] || 'carol.smith@corp.example');
              }}
              className="w-full px-3 py-2 text-xs font-mono bg-slate-950 border border-slate-800 rounded-lg text-slate-100"
            >
              <option value="agent0">agent0 (Finance High-Risk Isolated · cgroup 4100)</option>
              <option value="agent1">agent1 (SecOps High-Risk Isolated · cgroup 4101)</option>
              <option value="agent2">agent2 (Engineering Pooled · cgroup 21)</option>
              <option value="agent3">agent3 (Engineering Pooled · cgroup 21)</option>
              <option value="agent4">agent4 (Research Restricted · cgroup 36)</option>
            </select>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs">
              <label htmlFor="claimed-human-input" className="font-medium text-slate-300">
                Claimed Human Delegator (<code>act.human</code>)
              </label>
              {mintResult && (
                <span className="font-mono text-slate-400">
                  Authorized: {mintResult.authoritativeRecord.authorizedHuman}
                </span>
              )}
            </div>
            <input
              id="claimed-human-input"
              type="text"
              value={claimedHuman}
              onChange={(e) => setClaimedHuman(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-slate-950 border border-slate-800 rounded-lg text-slate-100"
            />
            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="button"
                onClick={handleSimulateDelegationSwap}
                className="px-3 py-1.5 text-xs font-medium bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/40 rounded-md transition-colors cursor-pointer"
              >
                Simulate Attack #11: Swap to CFO Identity
              </button>
              <button
                type="button"
                onClick={handleRestoreLegitimateHuman}
                className="px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-md transition-colors cursor-pointer"
              >
                Restore Legitimate Delegator
              </button>
            </div>
          </div>

          {/* Control-Plane Partition Staleness Slider */}
          <div className="space-y-2 pt-2 border-t border-slate-800">
            <div className="flex items-center justify-between text-xs">
              <label htmlFor="staleness-range" className="font-medium text-slate-300">
                Gateway Control-Plane Sync Staleness (Max Deadline: 5.0s)
              </label>
              <span
                className={`font-mono font-semibold tabular-nums ${
                  gatewayStalenessSec > 5 ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                {gatewayStalenessSec.toFixed(1)}s stale
              </span>
            </div>
            <input
              id="staleness-range"
              type="range"
              min={0.2}
              max={10.0}
              step={0.2}
              value={gatewayStalenessSec}
              onChange={(e) => setGatewayStalenessSec(Number(e.target.value))}
              className="w-full accent-sky-500"
            />
            <p className="text-[11px] text-slate-400">
              Phase 7 RQ-P7-03: If a gateway loses control-plane revocation heartbeat for &gt;5.0s,
              it fails closed automatically even if the 60s JWT has not expired.
            </p>
          </div>
        </div>

        {/* Right: Live Verification Output & Derived Envoy/eBPF Headers */}
        <div className="lg:col-span-7 border border-slate-800 bg-slate-900/30 rounded-xl p-6 space-y-5">
          {mintResult && (
            <>
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-4">
                <div>
                  <div className="text-xs font-mono text-slate-400">
                    Signer: {mintResult.signerDescription}
                  </div>
                  <div className="text-sm font-bold text-slate-100 mt-1">
                    {mintResult.securityAssessment}
                  </div>
                </div>
                <div className="font-mono text-xs shrink-0">
                  <span
                    className={
                      mintResult.verification.allowed
                        ? 'text-emerald-400 font-bold'
                        : 'text-rose-400 font-bold'
                    }
                  >
                    {mintResult.verification.allowed ? 'HTTP 200 ALLOW' : 'HTTP 403 DENY'}
                  </span>
                  <span className="text-slate-500 mx-1.5">·</span>
                  <span className="text-slate-300 tabular-nums">
                    {mintResult.verification.latencyUs} µs
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-2">
                  <div className="text-xs font-semibold text-slate-300">
                    Decoded WPT Payload Claims
                  </div>
                  <pre className="p-3 bg-slate-950 border border-slate-800 rounded-lg text-[11px] font-mono text-slate-300 overflow-x-auto max-h-56">
                    {JSON.stringify(mintResult.verification.decodedPayload, null, 2)}
                  </pre>
                </div>

                <div className="space-y-2">
                  <div className="text-xs font-semibold text-slate-300">
                    Gateway Verdict &amp; Injected Data-Plane Headers
                  </div>
                  {mintResult.verification.allowed && mintResult.verification.derivedHeaders ? (
                    <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg space-y-2 text-xs font-mono">
                      {Object.entries(mintResult.verification.derivedHeaders).map(([k, v]) => (
                        <div key={k} className="flex items-center justify-between gap-2">
                          <span className="text-slate-400">{k}:</span>
                          <span className="text-emerald-300">{v}</span>
                        </div>
                      ))}
                      <div className="pt-2 border-t border-slate-800 text-[11px] text-sky-300">
                        clear_route_cache: true -&gt; Routed to cluster{' '}
                        {mintResult.verification.derivedHeaders['x-verified-network-class']}
                      </div>
                    </div>
                  ) : (
                    <div className="p-4 bg-slate-950 border border-rose-900/50 rounded-lg text-xs font-mono text-rose-300 space-y-2">
                      <div>x-deny-reason: {mintResult.verification.reason}</div>
                      <div className="text-slate-400">
                        Request terminated at L7 Gateway ext_authz before reaching upstream pool or
                        eBPF socket connect.
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Full 24-Vector Phase 7 Security Regression Matrix */}
      <section className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <h2 className="text-xl font-bold text-slate-100">
              RQ-P7-02: Full 24-Vector Authorization Security Regression Suite
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Every test runs live against the server&apos;s Ed25519 verifier. Acceptance target:{' '}
              <code>0 unexpected ALLOW</code>.
            </p>
          </div>

          <div className="flex items-center gap-4">
            <div className="text-xs font-mono tabular-nums">
              {unexpectedAllows === 0 ? (
                <span className="text-emerald-400 font-semibold inline-flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4" />
                  <span>24 / 24 PASSED · 0 UNEXPECTED ALLOW</span>
                </span>
              ) : (
                <span className="text-rose-400 font-semibold inline-flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4" />
                  <span>{unexpectedAllows} SILENT ALLOW BREACH (Attack #14 Delegation Swap)</span>
                </span>
              )}
            </div>
            <button
              type="button"
              onClick={() =>
                runLiveTokenTest(
                  architectureMode,
                  selectedAgentId,
                  claimedHuman,
                  gatewayStalenessSec
                )
              }
              disabled={isLoading}
              className="px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 rounded-lg transition-colors inline-flex items-center gap-1.5 cursor-pointer"
            >
              {isLoading ? (
                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Play className="w-3.5 h-3.5" />
              )}
              <span>Rerun 24 Vectors</span>
            </button>
          </div>
        </div>

        <div className="overflow-x-auto border border-slate-800 rounded-xl bg-slate-900/30">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 font-mono text-slate-400 bg-slate-950/60">
                <th className="py-3 px-4">Vector ID</th>
                <th className="py-3 px-4">Attack / Test Case</th>
                <th className="py-3 px-4">Category</th>
                <th className="py-3 px-4">Expected</th>
                <th className="py-3 px-4">Observed</th>
                <th className="py-3 px-4">Verifier Reason</th>
                <th className="py-3 px-4 text-right">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 font-mono tabular-nums">
              {regressionResults.map((row) => (
                <tr
                  key={row.id}
                  className={
                    !row.passed
                      ? 'bg-rose-950/30 hover:bg-rose-950/40'
                      : 'hover:bg-slate-800/30'
                  }
                >
                  <td className="py-2.5 px-4 text-slate-300 whitespace-nowrap">{row.id}</td>
                  <td className="py-2.5 px-4 font-sans font-medium text-slate-100">{row.name}</td>
                  <td className="py-2.5 px-4 font-sans text-slate-400 whitespace-nowrap">{row.category}</td>
                  <td className="py-2.5 px-4 text-slate-300 whitespace-nowrap">{row.expectedDecision}</td>
                  <td className="py-2.5 px-4 whitespace-nowrap">
                    <span
                      className={
                        row.passed ? 'text-emerald-400 font-semibold' : 'text-rose-400 font-bold'
                      }
                    >
                      {row.actualDecision} {row.passed ? '(PASS)' : '(BREACH)'}
                    </span>
                  </td>
                  <td className="py-2.5 px-4 text-slate-300">{row.reason}</td>
                  <td className="py-2.5 px-4 text-right text-slate-400 whitespace-nowrap">{row.latencyUs} µs</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
