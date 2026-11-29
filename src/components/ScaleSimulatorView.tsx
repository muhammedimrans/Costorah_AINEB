import React, { useState, useMemo } from 'react';
import {
  calculatePolicyClassScale,
  POLICY_DIMENSIONS,
  ScaleSimulationInput,
} from '../lib/policyEngine';
import { Cpu, Database, Network, RotateCcw } from 'lucide-react';

export const ScaleSimulatorView: React.FC = () => {
  const [simInput, setSimInput] = useState<ScaleSimulationInput>({
    agentCount: 1_000_000,
    templateCount: 40,
    networkExceptionRate: 0.05,
    requestsPerAgentPerSec: 0.1,
    destinationsPerClass: 12,
    upstreamProtocol: 'h2',
    highRiskIsolatedPct: 0.0005,
  });

  const result = useMemo(() => calculatePolicyClassScale(simInput), [simInput]);

  const handleResetDefaults = () => {
    setSimInput({
      agentCount: 1_000_000,
      templateCount: 40,
      networkExceptionRate: 0.05,
      requestsPerAgentPerSec: 0.1,
      destinationsPerClass: 12,
      upstreamProtocol: 'h2',
      highRiskIsolatedPct: 0.0005,
    });
  };

  return (
    <div className="space-y-10">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <div className="text-xs font-mono text-sky-400">
            Phase 4, 5, 6 &amp; 6B Empirical Model · Envoy 1.31.0 + Linux 6.18.44 BPF_MAP_TYPE_HASH
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold text-slate-50 mt-1">
            O(P) Policy-Class Data-Plane &amp; Kernel eBPF Capacity Simulator
          </h1>
          <p className="text-sm text-slate-400 mt-1 max-w-3xl">
            Prove why routing on a signed <code className="text-slate-200">policy_class</code> claim
            scales to 1,000,000+ AI agents without exploding Envoy route tables, file descriptors,
            or kernel eBPF hash map preallocation memory.
          </p>
        </div>
        <button
          type="button"
          onClick={handleResetDefaults}
          className="px-3.5 py-2 text-xs font-medium bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <RotateCcw className="w-3.5 h-3.5" />
          <span>Reset 1M Baseline</span>
        </button>
      </div>

      {/* Controls & Side-by-Side Comparison */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* Left: Simulation Controls */}
        <div className="lg:col-span-5 border border-slate-800 bg-slate-900/40 rounded-xl p-6 space-y-6">
          <h2 className="text-base font-bold text-slate-100">
            Enterprise Fleet &amp; Policy Parameters
          </h2>

          {/* Agent Fleet Size presets + slider */}
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs">
              <label htmlFor="agent-count-select" className="font-medium text-slate-300">
                Active Enterprise AI Agents (N)
              </label>
              <span className="font-mono font-bold text-sky-400 tabular-nums">
                {simInput.agentCount.toLocaleString()} agents
              </span>
            </div>
            <select
              id="agent-count-select"
              value={simInput.agentCount}
              onChange={(e) =>
                setSimInput((prev) => ({ ...prev, agentCount: Number(e.target.value) }))
              }
              className="w-full px-3 py-2 text-xs font-mono bg-slate-950 border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-sky-500"
            >
              <option value={1000}>1,000 Agents (Department Pilot)</option>
              <option value={10000}>10,000 Agents (Mid-Enterprise)</option>
              <option value={100000}>100,000 Agents (Global Enterprise)</option>
              <option value={1000000}>1,000,000 Agents (Phase 6B Full Scale)</option>
              <option value={2500000}>2,500,000 Agents (Hyperscale Fleet)</option>
            </select>
          </div>

          {/* Organizational Templates */}
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs">
              <label htmlFor="template-count-range" className="font-medium text-slate-300">
                Base Organizational Templates (Dept &times; Agent Role)
              </label>
              <span className="font-mono text-slate-200 tabular-nums">
                {simInput.templateCount} templates
              </span>
            </div>
            <input
              id="template-count-range"
              type="range"
              min={10}
              max={200}
              step={5}
              value={simInput.templateCount}
              onChange={(e) =>
                setSimInput((prev) => ({ ...prev, templateCount: Number(e.target.value) }))
              }
              className="w-full accent-sky-500"
            />
          </div>

          {/* Network Exception Rate */}
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs">
              <label htmlFor="exception-rate-range" className="font-medium text-slate-300">
                Network-Dimension Exception Rate (Bespoke Egress Rules)
              </label>
              <span className="font-mono text-amber-400 tabular-nums">
                {(simInput.networkExceptionRate * 100).toFixed(0)}% of agents
              </span>
            </div>
            <input
              id="exception-rate-range"
              type="range"
              min={0}
              max={0.5}
              step={0.01}
              value={simInput.networkExceptionRate}
              onChange={(e) =>
                setSimInput((prev) => ({
                  ...prev,
                  networkExceptionRate: Number(e.target.value),
                }))
              }
              className="w-full accent-sky-500"
            />
            <p className="text-[11px] text-slate-400">
              Phase 6B RQ4: Even when exceptions hit network dimensions, <code>P_network</code> is bounded by the 6 network-enforceable dimensions (&le; 86,400 max).
            </p>
          </div>

          {/* Request Rate per Agent */}
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs">
              <label htmlFor="rps-select" className="font-medium text-slate-300">
                Request Rate per Agent (req / agent / sec)
              </label>
              <span className="font-mono text-slate-200 tabular-nums">
                {result.totalRps.toLocaleString()} total RPS
              </span>
            </div>
            <select
              id="rps-select"
              value={simInput.requestsPerAgentPerSec}
              onChange={(e) =>
                setSimInput((prev) => ({
                  ...prev,
                  requestsPerAgentPerSec: Number(e.target.value),
                }))
              }
              className="w-full px-3 py-2 text-xs font-mono bg-slate-950 border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-sky-500"
            >
              <option value={0.01}>0.01 req/s/agent (Mostly Idle Background Agents)</option>
              <option value={0.1}>0.10 req/s/agent (Active Enterprise Copilot/Tool Fleet)</option>
              <option value={1.0}>1.00 req/s/agent (Sustained Autonomous Swarm Stress)</option>
            </select>
          </div>

          {/* Upstream Protocol Choice */}
          <div className="space-y-2">
            <label className="block text-xs font-medium text-slate-300">
              Upstream Gateway Transport Protocol (Phase 4 &amp; 5 Attribution Frontier)
            </label>
            <div className="grid grid-cols-3 gap-2">
              {[
                { id: 'h1', label: 'HTTP/1.1 TLS' },
                { id: 'h2', label: 'HTTP/2 TLS' },
                { id: 'h3_quic', label: 'HTTP/3 QUIC' },
              ].map((proto) => (
                <button
                  key={proto.id}
                  type="button"
                  onClick={() =>
                    setSimInput((prev) => ({
                      ...prev,
                      upstreamProtocol: proto.id as 'h1' | 'h2' | 'h3_quic',
                    }))
                  }
                  className={`px-3 py-2 text-xs font-mono rounded-lg border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    simInput.upstreamProtocol === proto.id
                      ? 'bg-sky-500/20 border-sky-400 text-sky-300 font-semibold'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {proto.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Right: Live Comparison Table & Capacity Cards */}
        <div className="lg:col-span-7 space-y-6">
          {/* O(N) vs O(P) Envoy Comparison Table */}
          <div className="border border-slate-800 bg-slate-900/30 rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-800 bg-slate-950/50 flex items-center justify-between">
              <div>
                <h3 className="text-sm font-bold text-slate-100">
                  Data-Plane Cost Comparison at N = {result.agentCount.toLocaleString()} Agents
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Per-Principal Routing O(N) vs. AegisClass Policy-Class Routing O(P_network)
                </p>
              </div>
              <span className="text-xs font-mono text-emerald-400">
                P_network / N = {result.pNetworkOverN}
              </span>
            </div>

            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 font-mono bg-slate-950/30">
                  <th className="py-3 px-5">Metric</th>
                  <th className="py-3 px-5 text-right text-rose-400">Per-Principal O(N)</th>
                  <th className="py-3 px-5 text-right text-emerald-400">
                    Policy-Class O(P_network)
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 font-mono tabular-nums">
                <tr>
                  <td className="py-3 px-5 font-sans text-slate-300">
                    Envoy Route Table Entries
                  </td>
                  <td className="py-3 px-5 text-right text-rose-300">
                    {result.perPrincipalRoutes.toLocaleString()} routes
                  </td>
                  <td className="py-3 px-5 text-right text-emerald-300 font-semibold">
                    {result.policyClassRoutes.toLocaleString()} routes
                  </td>
                </tr>
                <tr>
                  <td className="py-3 px-5 font-sans text-slate-300">
                    xDS / RDS Config Payload Size
                  </td>
                  <td className="py-3 px-5 text-right text-rose-300">
                    {result.perPrincipalConfigMB.toLocaleString()} MB
                  </td>
                  <td className="py-3 px-5 text-right text-emerald-300 font-semibold">
                    {result.policyClassConfigKB.toLocaleString()} KB
                  </td>
                </tr>
                <tr>
                  <td className="py-3 px-5 font-sans text-slate-300">
                    Gateway Startup / Reload Time
                  </td>
                  <td className="py-3 px-5 text-right text-rose-300">
                    {result.perPrincipalStartupSec} s
                  </td>
                  <td className="py-3 px-5 text-right text-emerald-300 font-semibold">
                    {result.policyClassStartupSec} s
                  </td>
                </tr>
                <tr>
                  <td className="py-3 px-5 font-sans text-slate-300">
                    Envoy Gateway Memory (RSS)
                  </td>
                  <td className="py-3 px-5 text-right text-rose-300">
                    {result.perPrincipalRssMB.toLocaleString()} MB
                  </td>
                  <td className="py-3 px-5 text-right text-emerald-300 font-semibold">
                    {result.policyClassRssMB.toLocaleString()} MB
                  </td>
                </tr>
                <tr>
                  <td className="py-3 px-5 font-sans text-slate-300">
                    Route Lookup Request Latency (p50)
                  </td>
                  <td className="py-3 px-5 text-right text-rose-300">
                    {result.perPrincipalLatencyP50Ms} ms
                  </td>
                  <td className="py-3 px-5 text-right text-emerald-300 font-semibold">
                    {result.policyClassLatencyP50Ms} ms
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          {/* 3 Architectural Sub-Cards: Crypto Cores, eBPF Verdict Map, Attribution Frontier */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="border border-slate-800 bg-slate-900/40 rounded-xl p-5 space-y-2">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Ed25519 Verify Fleet</span>
                <Cpu className="w-4 h-4 text-sky-400" />
              </div>
              <div className="text-2xl font-bold font-mono tabular-nums text-slate-50">
                {result.ed25519VerifyCoresNative} cores
              </div>
              <p className="text-xs text-slate-400">
                At 9,189 verify+SHA256/s/core (OpenSSL C) vs{' '}
                <span className="font-mono text-slate-300">
                  {result.ed25519VerifyCoresPythonFloor}
                </span>{' '}
                cores in Python. Control-plane token signing needs{' '}
                <span className="font-mono text-emerald-400">
                  {result.ed25519SignCoresControlPlane}
                </span>{' '}
                core.
              </p>
            </div>

            <div className="border border-slate-800 bg-slate-900/40 rounded-xl p-5 space-y-2">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>eBPF Verdict Map</span>
                <Database className="w-4 h-4 text-emerald-400" />
              </div>
              <div className="text-2xl font-bold font-mono tabular-nums text-slate-50">
                {result.ebpfActiveEntries.toLocaleString()} rules
              </div>
              <p className="text-xs text-slate-400">
                Keyed by <code>(cgroup_id, daddr, dport)</code>. Lookup p50:{' '}
                <span className="font-mono text-emerald-400">{result.ebpfLookupP50Us} µs</span> ·
                Prealloc RAM: <span className="font-mono text-slate-200">{result.ebpfPreallocRamMB} MB</span>.
              </p>
            </div>

            <div className="border border-slate-800 bg-slate-900/40 rounded-xl p-5 space-y-2">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Attribution vs Pooling</span>
                <Network className="w-4 h-4 text-amber-400" />
              </div>
              <div className="text-2xl font-bold font-mono tabular-nums text-slate-50">
                {(result.networkAttributionExactRate * 100).toFixed(1)}% L4
              </div>
              <p className="text-xs text-slate-400">
                Upstream conns:{' '}
                <span className="font-mono text-slate-200">
                  {result.upstreamConnections.toLocaleString()}
                </span>
                . L7 Gateway Audit completeness stays{' '}
                <span className="font-mono text-emerald-400">100.0%</span> across all protocols.
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* Section: The 14 Enterprise Policy Dimensions Breakdown (Phase 6B RQ4) */}
      <section className="space-y-4">
        <div className="border-b border-slate-800 pb-3 flex flex-col sm:flex-row sm:items-end justify-between gap-2">
          <div>
            <h2 className="text-xl font-bold text-slate-100">
              Why P_network Never Explodes: The 14-Dimension Policy Partition (Phase 6B RQ4)
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Total combinatoric policy space <code>P_policy</code> is 2,239,488,000, but only 6
              dimensions are observable/enforceable at L3/L4 (<code>P_network</code> max = 86,400;
              active = {result.activePNetwork.toLocaleString()}). The other 8 dimensions are enforced
              per-request at L7 without splitting upstream connection pools.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* 6 Network-Enforceable Dimensions */}
          <div className="border border-slate-800 bg-slate-900/30 rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-emerald-400">
                6 Network-Enforceable Dimensions (Keys Pool &amp; eBPF Verdict Map)
              </h3>
              <span className="text-xs font-mono text-slate-400">Max Product: 86,400</span>
            </div>
            <div className="divide-y divide-slate-800/80 text-xs">
              {POLICY_DIMENSIONS.filter((d) => d.networkEnforceable).map((dim) => (
                <div key={dim.id} className="py-2.5 flex items-center justify-between gap-4">
                  <div>
                    <span className="font-semibold text-slate-200">{dim.label}</span>
                    <div className="text-slate-400 font-mono text-[11px] mt-0.5">
                      {dim.exampleValues.join(' · ')}
                    </div>
                  </div>
                  <span className="font-mono text-emerald-300 shrink-0">
                    card = {dim.cardinality}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* 8 L7 Request-Enforced Dimensions */}
          <div className="border border-slate-800 bg-slate-900/30 rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-sky-400">
                8 L7 Request-Enforced Dimensions (Zero Connection Pool Cost)
              </h3>
              <span className="text-xs font-mono text-slate-400">Enforced in ext_authz / WAF</span>
            </div>
            <div className="divide-y divide-slate-800/80 text-xs">
              {POLICY_DIMENSIONS.filter((d) => !d.networkEnforceable).map((dim) => (
                <div key={dim.id} className="py-2.5 flex items-center justify-between gap-4">
                  <div>
                    <span className="font-semibold text-slate-200">{dim.label}</span>
                    <div className="text-slate-400 font-mono text-[11px] mt-0.5">
                      {dim.exampleValues.join(' · ')}
                    </div>
                  </div>
                  <span className="font-mono text-sky-300 shrink-0">
                    card = {dim.cardinality}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>
    </div>
  );
};
