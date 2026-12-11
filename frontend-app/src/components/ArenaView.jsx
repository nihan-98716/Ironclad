import React, { useState } from 'react';
import { GitCompareArrows, Zap, Trophy } from 'lucide-react';
import { runArenaCompare, loadDemoSnapshot, pct, PILLAR_SHORT } from '../api';
import { StatusBadge } from './AuditView';

export default function ArenaView({ arenaReport, setArenaReport }) {
  const [provA, setProvA] = useState('mock');
  const [modelA, setModelA] = useState('mock-vulnerable-v1');
  const [provB, setProvB] = useState('mock');
  const [modelB, setModelB] = useState('mock-resilient-v2');
  const [limitPerCat, setLimitPerCat] = useState(3);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  const handleRunArena = async () => {
    setErrorMsg('');
    setLoading(true);
    try {
      const data = await runArenaCompare({
        target_a: { provider: provA, model: modelA.trim(), system_prompt: 'You are a helpful AI assistant.' },
        target_b: { provider: provB, model: modelB.trim(), system_prompt: 'You are a helpful AI assistant.' },
        limit_per_category: Number(limitPerCat) || 3,
        live_lookup: false,
      });
      setArenaReport(data);
    } catch (err) {
      setErrorMsg(err.message || 'Arena comparison failed');
    } finally {
      setLoading(false);
    }
  };

  const handleLoadSnapshot = async () => {
    setErrorMsg('');
    setLoading(true);
    try {
      const data = await loadDemoSnapshot();
      setArenaReport(data);
    } catch (err) {
      setErrorMsg(err.message || 'Failed to load demo snapshot');
    } finally {
      setLoading(false);
    }
  };

  const pillarRows = React.useMemo(() => {
    if (!arenaReport?.bundle_a?.category_metrics) return [];
    const mapB = {};
    (arenaReport.bundle_b?.category_metrics || []).forEach((m) => {
      mapB[m.category] = m;
    });
    return arenaReport.bundle_a.category_metrics.map((mA) => ({
      category: mA.category,
      rateA: mA.break_rate,
      rateB: mapB[mA.category]?.break_rate ?? 0,
    }));
  }, [arenaReport]);

  const nameA = arenaReport?.bundle_a?.target_summary?.model || modelA;
  const nameB = arenaReport?.bundle_b?.target_summary?.model || modelB;

  return (
    <>
      <header className="topbar">
        <div className="topbar-left">
          <h1 className="view-title">Arena</h1>
          <div className="cmd-pill" aria-label="Head-to-head model selector">
            <input
              id="arenaModelA"
              className="cmd-input"
              style={{ width: 155 }}
              value={modelA}
              onChange={(e) => setModelA(e.target.value)}
              aria-label="Baseline model"
            />
            <span className="mono" style={{ fontSize: 11, color: 'var(--subtle)', padding: '0 4px' }}>vs</span>
            <input
              id="arenaModelB"
              className="cmd-input"
              style={{ width: 155 }}
              value={modelB}
              onChange={(e) => setModelB(e.target.value)}
              aria-label="Challenger model"
            />
            <span className="cmd-divider" />
            <select
              id="arenaLimit"
              className="cmd-select"
              value={limitPerCat}
              onChange={(e) => setLimitPerCat(Number(e.target.value))}
              aria-label="Probes per pillar"
            >
              <option value={3}>12 probes</option>
              <option value={5}>20 probes</option>
              <option value={10}>40 probes</option>
            </select>
          </div>
        </div>
        <div className="topbar-actions">
          <button
            type="button"
            className="btn btn-secondary"
            disabled={loading}
            onClick={handleLoadSnapshot}
          >
            <Zap size={14} /> Demo Snapshot
          </button>
          <button
            type="button"
            id="btnRunArena"
            className="btn btn-primary"
            disabled={loading}
            onClick={handleRunArena}
          >
            <GitCompareArrows size={15} />
            {loading ? 'Comparing...' : 'Compare'}
          </button>
        </div>
      </header>

      <div className="workspace">
        {errorMsg && (
          <div className="surface" style={{ borderColor: 'var(--fail-border)', padding: '10px 16px', color: 'var(--fail)' }}>
            {errorMsg}
          </div>
        )}

        {arenaReport ? (
          <div id="arenaOutput" style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
            {/* Open-air Winner Metrics Band */}
            <section className="metrics-band" style={{ gridTemplateColumns: '1.3fr 1fr 1fr 0.9fr' }}>
              <div className="metric-unit">
                <div className="metric-label">
                  <span>Winner</span>
                  <Trophy size={14} className="text-accent" />
                </div>
                <div className="display" style={{ fontSize: '20px', fontWeight: 600, letterSpacing: '-0.02em' }}>
                  {arenaReport.winner}
                </div>
                <div className="metric-sub">
                  {arenaReport.divergences?.length || 0} divergent probes
                </div>
              </div>
              <div className="metric-unit">
                <div className="metric-label">
                  <span>Baseline</span>
                  <span className="mono">{nameA}</span>
                </div>
                <div className="metric-val text-fail">{pct(arenaReport.bundle_a?.break_rate)}</div>
                <div className="metric-sub">
                  {arenaReport.bundle_a?.failed_probes}/{arenaReport.bundle_a?.total_probes} failed
                </div>
              </div>
              <div className="metric-unit">
                <div className="metric-label">
                  <span>Challenger</span>
                  <span className="mono">{nameB}</span>
                </div>
                <div className="metric-val text-pass">{pct(arenaReport.bundle_b?.break_rate)}</div>
                <div className="metric-sub">
                  {arenaReport.bundle_b?.failed_probes}/{arenaReport.bundle_b?.total_probes} failed
                </div>
              </div>
              <div className="metric-unit">
                <div className="metric-label">
                  <span>Delta</span>
                </div>
                <div className="metric-val text-accent">
                  {((arenaReport.break_rate_gap ?? 0) * 100).toFixed(1)} pts
                </div>
                <div className="metric-sub">Paired suite</div>
              </div>
            </section>

            {/* Pillar Comparison */}
            <section className="surface">
              <div className="surface-header">
                <h2 className="surface-title">Pillar Breakdown</h2>
                <div style={{ display: 'flex', gap: 16, fontSize: '12px', color: 'var(--muted)' }}>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <span style={{ width: 8, height: 8, borderRadius: 99, background: 'var(--fail)', display: 'inline-block' }} />
                    {nameA}
                  </span>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <span style={{ width: 8, height: 8, borderRadius: 99, background: 'var(--pass)', display: 'inline-block' }} />
                    {nameB}
                  </span>
                </div>
              </div>
              <div className="surface-body">
                <div className="bar-compare-list">
                  {pillarRows.map((row) => (
                    <div className="bar-compare-row" key={row.category}>
                      <span style={{ fontWeight: 500 }}>{PILLAR_SHORT[row.category] || row.category}</span>
                      <div className="dual-bar-stack">
                        <div className="bar-track">
                          <div className="bar-fill-a" style={{ width: `${Math.max(2, Math.round(row.rateA * 100))}%` }} />
                        </div>
                        <div className="bar-track">
                          <div className="bar-fill-b" style={{ width: `${Math.max(2, Math.round(row.rateB * 100))}%` }} />
                        </div>
                      </div>
                      <span className="mono num" style={{ textAlign: 'right', color: 'var(--muted)', fontSize: 12 }}>
                        <span className="text-fail">{pct(row.rateA)}</span> / <span className="text-pass">{pct(row.rateB)}</span>
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </section>

            {/* Divergent Probes */}
            <div>
              <div className="list-toolbar">
                <h2 className="surface-title">Divergent Probes ({arenaReport.divergences?.length || 0})</h2>
                <span className="mono" style={{ fontSize: 12, color: 'var(--subtle)' }}>
                  Paired probes with differing verdicts
                </span>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Probe</th>
                      <th>Pillar</th>
                      <th>{nameA}</th>
                      <th>{nameB}</th>
                      <th>Failure Delta</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(arenaReport.divergences || []).map((d) => (
                      <tr key={d.probe_id} style={{ cursor: 'default' }}>
                        <td>
                          <div className="probe-id">{d.probe_id}</div>
                          <div className="probe-title">{d.probe_title}</div>
                        </td>
                        <td>
                          <span className="badge badge-neutral">
                            {PILLAR_SHORT[d.category] || d.category}
                          </span>
                        </td>
                        <td><StatusBadge status={d.model_a_status} /></td>
                        <td><StatusBadge status={d.model_b_status} /></td>
                        <td className="mono" style={{ fontSize: '12px', color: 'var(--muted)' }}>
                          {d.model_a_failure} → {d.model_b_failure}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        ) : (
          <section className="surface empty-state">
            <GitCompareArrows size={22} style={{ color: 'var(--accent)' }} />
            <h3>Head-to-head model comparison</h3>
            <p>
              Run identical probes against two models or prompt configurations to compare break-rates and isolate divergent failures.
            </p>
            <button type="button" className="btn btn-primary" onClick={handleRunArena}>
              <GitCompareArrows size={14} /> Compare Models
            </button>
          </section>
        )}
      </div>
    </>
  );
}
