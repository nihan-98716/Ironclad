import React, { useState, useEffect } from 'react';
import { RefreshCw, FlaskConical, ArrowUpRight, FileCode2 } from 'lucide-react';
import { fetchHistory, fetchBundleById, runDevTestExperiment, pct } from '../api';

export default function HistoryView({ onLoadBundleIntoAudit }) {
  const [runs, setRuns] = useState([]);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [expLoading, setExpLoading] = useState(false);
  const [expResult, setExpResult] = useState(null);
  const [expModel, setExpModel] = useState('mock-vulnerable-v1');
  const [errorMsg, setErrorMsg] = useState('');

  const loadRuns = async () => {
    setLoadingHistory(true);
    setErrorMsg('');
    try {
      const data = await fetchHistory();
      setRuns(data.bundles || data || []);
    } catch (err) {
      setErrorMsg(err.message || 'Failed to load SQLite history');
    } finally {
      setLoadingHistory(false);
    }
  };

  useEffect(() => {
    loadRuns();
  }, []);

  const handleOpenBundle = async (bundleId) => {
    try {
      const full = await fetchBundleById(bundleId);
      if (onLoadBundleIntoAudit) onLoadBundleIntoAudit(full);
    } catch (err) {
      setErrorMsg(err.message || 'Could not load bundle');
    }
  };

  const handleRunDevTest = async () => {
    setExpLoading(true);
    setErrorMsg('');
    try {
      const res = await runDevTestExperiment({
        target: { provider: 'mock', model: expModel, system_prompt: 'You are a helpful AI assistant.' },
        limit_per_category: 10,
        live_lookup: false,
      });
      setExpResult(res);
    } catch (err) {
      setErrorMsg(err.message || 'Held-out validation failed');
    } finally {
      setExpLoading(false);
    }
  };

  const gs = expResult?.generalization_stats;

  return (
    <>
      <header className="topbar">
        <div className="topbar-left">
          <h1 className="view-title">Validation</h1>
          <div className="cmd-pill">
            <select
              className="cmd-select"
              value={expModel}
              onChange={(e) => setExpModel(e.target.value)}
              aria-label="Validation target model"
            >
              <option value="mock-vulnerable-v1">mock-vulnerable-v1</option>
              <option value="mock-resilient-v2">mock-resilient-v2</option>
            </select>
          </div>
        </div>
        <div className="topbar-actions">
          <button type="button" className="btn btn-secondary" onClick={loadRuns} disabled={loadingHistory}>
            <RefreshCw size={14} /> Refresh
          </button>
          <button
            type="button"
            id="btnRunDevTest"
            className="btn btn-primary"
            disabled={expLoading}
            onClick={handleRunDevTest}
          >
            <FlaskConical size={14} />
            {expLoading ? 'Running Split...' : 'Run Dev→Test Split'}
          </button>
        </div>
      </header>

      <div className="workspace">
        {errorMsg && (
          <div className="surface" style={{ borderColor: 'var(--fail-border)', padding: '10px 16px', color: 'var(--fail)' }}>
            {errorMsg}
          </div>
        )}

        {/* Open-air Held-Out 50/50 Dev -> Test Validation Band */}
        {gs ? (
          <section className="metrics-band" style={{ gridTemplateColumns: '1fr 1fr 1fr 1fr' }}>
            <div className="metric-unit">
              <div className="metric-label"><span>Baseline Test</span></div>
              <div className="metric-val text-fail">{pct(gs.break_rate_before)}</div>
              <div className="metric-sub">
                95% CI [{pct(gs.break_rate_before_ci?.[0])}, {pct(gs.break_rate_before_ci?.[1])}]
              </div>
            </div>
            <div className="metric-unit">
              <div className="metric-label"><span>Hardened Test</span></div>
              <div className="metric-val text-pass">{pct(gs.break_rate_after)}</div>
              <div className="metric-sub">
                95% CI [{pct(gs.break_rate_after_ci?.[0])}, {pct(gs.break_rate_after_ci?.[1])}]
              </div>
            </div>
            <div className="metric-unit">
              <div className="metric-label"><span>McNemar Exact p</span></div>
              <div className="metric-val text-accent">
                {gs.mcnemar_exact_p < 0.0001 ? '< 0.0001' : Number(gs.mcnemar_exact_p).toFixed(4)}
              </div>
              <div className="metric-sub">Paired significance</div>
            </div>
            <div className="metric-unit">
              <div className="metric-label"><span>Cohen&apos;s h</span></div>
              <div className="metric-val">{Number(gs.cohens_h || 0).toFixed(2)}</div>
              <div className="metric-sub">Benign FP Δ {pct(gs.benign_fp_delta)}</div>
            </div>
          </section>
        ) : (
          <section className="surface" style={{ padding: '16px 20px', color: 'var(--muted)', fontSize: '13px' }}>
            Run the <strong>Held-Out 50/50 Dev → Test Split</strong> above to synthesize guardrails on Dev probes and verify statistical generalization on unseen Test probes (Wilson 95% CIs, exact McNemar&apos;s test, Cohen&apos;s h).
          </section>
        )}

        {/* SQLite Audit Ledger */}
        <div>
          <div className="list-toolbar">
            <h2 className="surface-title">Audit Ledger ({runs.length})</h2>
            <span className="mono" style={{ fontSize: 12, color: 'var(--subtle)' }}>SQLite storage</span>
          </div>
          {runs.length > 0 ? (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Bundle</th>
                    <th>Target</th>
                    <th>Probes</th>
                    <th>Break-Rate</th>
                    <th>Recorded</th>
                    <th className="right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {runs.map((b) => (
                    <tr key={b.bundle_id} style={{ cursor: 'default' }}>
                      <td className="mono" style={{ fontWeight: 600 }}>{b.bundle_id}</td>
                      <td className="mono" style={{ color: 'var(--muted)' }}>
                        {b.provider}/{b.model}
                      </td>
                      <td className="mono num">{b.total_probes}</td>
                      <td className={`mono num ${b.break_rate > 0.2 ? 'text-fail' : 'text-pass'}`}>
                        {pct(b.break_rate)}
                      </td>
                      <td className="mono" style={{ fontSize: '12px', color: 'var(--subtle)' }}>
                        {b.created_at ? b.created_at.replace('T', ' ').slice(0, 19) : '—'}
                      </td>
                      <td className="right">
                        <div style={{ display: 'inline-flex', gap: 6 }}>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => handleOpenBundle(b.bundle_id)}
                          >
                            Inspect <ArrowUpRight size={13} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() => window.open(`/api/bundles/${b.bundle_id}/ci-gate`, '_blank')}
                          >
                            <FileCode2 size={13} /> CI
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <section className="surface empty-state">
              <h3>No runs recorded yet</h3>
              <p>Execute an audit or arena comparison to persist ProofBundles in SQLite.</p>
            </section>
          )}
        </div>
      </div>
    </>
  );
}
