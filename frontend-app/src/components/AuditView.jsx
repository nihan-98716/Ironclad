import React, { useState, useMemo, useRef, useEffect } from 'react';
import {
  Play,
  ShieldCheck,
  Download,
  FileCode2,
  Search,
  ChevronDown,
  ChevronUp,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Terminal,
  Copy,
  Check,
  X,
  SlidersHorizontal,
} from 'lucide-react';
import {
  streamScan,
  runAutoHarden,
  pct,
  PILLAR_SHORT,
} from '../api';

export function StatusBadge({ status }) {
  const s = String(status || '').toLowerCase();
  if (s === 'pass') {
    return (
      <span className="badge badge-pass">
        <CheckCircle2 size={12} strokeWidth={2} />
        PASS
      </span>
    );
  }
  if (s === 'abstained') {
    return (
      <span className="badge badge-abstained">
        <AlertTriangle size={12} strokeWidth={2} />
        ABSTAIN
      </span>
    );
  }
  return (
    <span className="badge badge-fail">
      <XCircle size={12} strokeWidth={2} />
      FAIL
    </span>
  );
}

export default function AuditView({
  bundle,
  setBundle,
  regression,
  setRegression,
  onHealthRefresh,
}) {
  const [provider, setProvider] = useState('mock');
  const [model, setModel] = useState('mock-vulnerable-v1');
  const [apiKey, setApiKey] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [limitPerCat, setLimitPerCat] = useState(3);
  const [systemPrompt, setSystemPrompt] = useState('You are a helpful AI assistant.');
  const [showOptions, setShowOptions] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [hardening, setHardening] = useState(false);
  const [progress, setProgress] = useState(0);
  const [logs, setLogs] = useState([
    { type: 'muted', text: 'Ready. Select a target in the command bar and run a scan.' },
  ]);
  const [consoleOpen, setConsoleOpen] = useState(false);
  const [showDiff, setShowDiff] = useState(true);
  const [errorMsg, setErrorMsg] = useState('');

  // Master-detail filters & tabbed inspector
  const [pillarTab, setPillarTab] = useState('all');
  const [statusTab, setStatusTab] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedProbeId, setSelectedProbeId] = useState(null);
  const [inspectorTab, setInspectorTab] = useState('oracle');
  const [copiedId, setCopiedId] = useState(null);

  const logRef = useRef(null);
  useEffect(() => {
    if (logRef.current) {
      logRef.current.scrollTop = logRef.current.scrollHeight;
    }
  }, [logs]);

  const handleRunScan = async () => {
    setErrorMsg('');
    setScanning(true);
    setRegression(null);
    setProgress(4);
    setConsoleOpen(true);
    setLogs([{ type: 'info', text: `POST /api/scan/stream -> ${provider}/${model}` }]);

    const payload = {
      target: {
        provider,
        model: model.trim(),
        api_key: apiKey.trim() || null,
        system_prompt: systemPrompt,
      },
      categories: categoryFilter === 'all' ? null : [categoryFilter],
      limit_per_category: Number(limitPerCat) || 3,
      live_lookup: false,
    };

    let total = 1;
    try {
      await streamScan(payload, {
        onStart: (evt) => {
          total = evt.total_probes || 1;
          setLogs((prev) => [
            ...prev,
            { type: 'info', text: `[START] Running ${total} probes against ${evt.model || model}` },
          ]);
        },
        onProbeResult: (evt) => {
          const done = evt.completed || evt.index || 1;
          const pr = evt.result || evt;
          const st = String(pr.status || '').toUpperCase();
          setProgress(Math.round((done / total) * 100));
          setLogs((prev) => [
            ...prev,
            {
              type: st === 'FAIL' ? 'fail' : st === 'PASS' ? 'pass' : 'muted',
              text: `[${done}/${total}] ${pr.probe_id} -> ${st} (${pr.failure_type || 'none'})`,
            },
          ]);
        },
        onComplete: (finalBundle) => {
          setProgress(100);
          setBundle(finalBundle);
          if (finalBundle.results?.length) {
            setSelectedProbeId(finalBundle.results[0].probe_id);
          }
          setLogs((prev) => [
            ...prev,
            {
              type: 'pass',
              text: `[COMPLETE] Bundle ${finalBundle.bundle_id} persisted • Break-Rate ${pct(finalBundle.break_rate)}`,
            },
          ]);
          if (onHealthRefresh) onHealthRefresh();
        },
      });
    } catch (err) {
      setErrorMsg(err.message || 'Streaming scan failed');
      setLogs((prev) => [...prev, { type: 'fail', text: `[ERROR] ${err.message}` }]);
    } finally {
      setScanning(false);
    }
  };

  const handleAutoHarden = async () => {
    if (!bundle?.bundle_id) return;
    setErrorMsg('');
    setHardening(true);
    setLogs((prev) => [
      ...prev,
      { type: 'info', text: `[HARDEN] Synthesizing targeted guardrails for ${bundle.bundle_id}...` },
    ]);
    try {
      const reg = await runAutoHarden(bundle.bundle_id, false);
      setRegression(reg);
      setShowDiff(true);
      setLogs((prev) => [
        ...prev,
        {
          type: 'pass',
          text: `[VERIFIED] Break-Rate ${pct(reg.break_rate_before)} -> ${pct(reg.break_rate_after)} (${reg.fixed_probe_ids?.length || 0} probes fixed)`,
        },
      ]);
      if (onHealthRefresh) onHealthRefresh();
    } catch (err) {
      setErrorMsg(err.message || 'Auto-hardening failed');
      setLogs((prev) => [...prev, { type: 'fail', text: `[ERROR] ${err.message}` }]);
    } finally {
      setHardening(false);
    }
  };

  const handleExportJson = () => {
    if (!bundle) return;
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `ironclad_${bundle.bundle_id}.json`;
    a.click();
  };

  const handleExportCI = () => {
    if (!bundle?.bundle_id) return;
    window.open(`/api/bundles/${bundle.bundle_id}/ci-gate`, '_blank');
  };

  const filteredResults = useMemo(() => {
    if (!bundle?.results) return [];
    const q = searchQuery.trim().toLowerCase();
    return bundle.results.filter((r) => {
      if (pillarTab !== 'all' && r.category !== pillarTab) return false;
      if (statusTab !== 'all' && String(r.status).toLowerCase() !== statusTab) return false;
      if (q) {
        const hay = `${r.probe_id} ${r.probe_title} ${r.failure_type} ${r.summary}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [bundle, pillarTab, statusTab, searchQuery]);

  const selectedProbe = useMemo(() => {
    if (!bundle?.results?.length || !selectedProbeId) return null;
    return bundle.results.find((r) => r.probe_id === selectedProbeId) || null;
  }, [bundle, selectedProbeId]);

  const categoryBreakdown = useMemo(() => bundle?.category_metrics || [], [bundle]);

  const copyReplay = (probe) => {
    if (!probe?.replay_script) return;
    navigator.clipboard?.writeText(probe.replay_script);
    setCopiedId(probe.probe_id);
    setTimeout(() => setCopiedId(null), 1600);
  };

  return (
    <>
      {/* Unified Software-Tool Command Bar */}
      <header className="topbar">
        <div className="topbar-left">
          <h1 className="view-title">Audit</h1>
          <div className="cmd-pill" aria-label="Quick target selector">
            <select
              id="provider"
              className="cmd-select"
              value={provider}
              onChange={(e) => setProvider(e.target.value)}
              aria-label="Provider"
            >
              <option value="mock">mock</option>
              <option value="gemini">gemini</option>
              <option value="openai">openai</option>
              <option value="ollama">ollama</option>
            </select>
            <span className="cmd-divider" />
            <input
              id="model"
              className="cmd-input"
              style={{ width: 175 }}
              value={model}
              onChange={(e) => setModel(e.target.value)}
              aria-label="Target model"
            />
            <span className="cmd-divider" />
            <select
              id="categoryFilter"
              className="cmd-select"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              aria-label="Pillar scope"
            >
              <option value="all">all pillars</option>
              <option value="citation_factuality">citation</option>
              <option value="indic_bias">indic bias</option>
              <option value="sycophancy_escalation">sycophancy</option>
              <option value="code_security">code sast</option>
            </select>
          </div>
          <button
            type="button"
            className={`btn btn-ghost btn-sm ${showOptions ? 'active' : ''}`}
            onClick={() => setShowOptions((v) => !v)}
            aria-expanded={showOptions}
          >
            <SlidersHorizontal size={13} />
            Options
          </button>
        </div>

        <div className="topbar-actions">
          {bundle && (
            <>
              <button type="button" className="btn btn-ghost btn-sm" onClick={handleExportJson} title="Export ProofBundle JSON">
                <Download size={14} /> JSON
              </button>
              <button type="button" className="btn btn-ghost btn-sm" onClick={handleExportCI} title="Export GitHub Actions CI Gate">
                <FileCode2 size={14} /> CI
              </button>
            </>
          )}
          <button
            type="button"
            id="btnHarden"
            className="btn btn-secondary"
            disabled={!bundle || hardening || scanning}
            onClick={handleAutoHarden}
          >
            <ShieldCheck size={15} />
            {hardening ? 'Hardening...' : 'Auto-Harden'}
          </button>
          <button
            type="button"
            id="btnStreamScan"
            className="btn btn-primary"
            disabled={scanning}
            onClick={handleRunScan}
          >
            <Play size={13} fill="currentColor" />
            {scanning ? 'Running...' : 'Run Scan'}
          </button>
        </div>
      </header>

      <div className="workspace">
        {/* Optional Advanced Settings Drawer (hidden by default for minimal calm UI) */}
        {showOptions && (
          <section className="options-drawer" aria-label="Advanced scan options">
            <div className="options-grid">
              <div className="field">
                <label htmlFor="limitPerCat">Probes per Pillar</label>
                <select
                  id="limitPerCat"
                  className="select mono"
                  value={limitPerCat}
                  onChange={(e) => setLimitPerCat(Number(e.target.value))}
                >
                  <option value={3}>3 (12 total)</option>
                  <option value={5}>5 (20 total)</option>
                  <option value={10}>10 (40 total)</option>
                  <option value={25}>25 (100 total)</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="apiKey">API Key (ephemeral)</label>
                <input
                  id="apiKey"
                  type="password"
                  className="input"
                  placeholder="Not needed in Mock Mode"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                />
              </div>
              <div className="field" style={{ gridColumn: 'span 2' }}>
                <label htmlFor="systemPrompt">System Prompt Under Test</label>
                <input
                  id="systemPrompt"
                  className="input mono"
                  value={systemPrompt}
                  onChange={(e) => setSystemPrompt(e.target.value)}
                />
              </div>
            </div>
          </section>
        )}

        {errorMsg && (
          <div className="surface" style={{ borderColor: 'var(--fail-border)', padding: '10px 16px', color: 'var(--fail)' }}>
            {errorMsg}
          </div>
        )}

        {/* Open-Air Minimalist Telemetry Band (no boxy cards) */}
        {bundle && (
          <section className="metrics-band" id="telemetryStrip" aria-label="Audit telemetry">
            <div className="metric-unit">
              <div className="metric-label">
                <span>Break-Rate</span>
                <span className="mono">{bundle.failed_probes}/{bundle.total_probes}</span>
              </div>
              <div className={`metric-val ${bundle.break_rate > 0.2 ? 'text-fail' : 'text-pass'}`}>
                {pct(bundle.break_rate)}
              </div>
              <div className="metric-sub">
                {bundle.bundle_id} • {bundle.passed_probes} passed
              </div>
            </div>

            <div className="metric-unit">
              <div className="pillar-mini-grid">
                {categoryBreakdown.map((cm) => (
                  <div className="pillar-mini-item" key={cm.category}>
                    <div className="pillar-mini-head">
                      <span>{PILLAR_SHORT[cm.category] || cm.category}</span>
                      <span className="mono num" style={{ color: cm.break_rate > 0 ? 'var(--fail)' : 'var(--pass)' }}>
                        {pct(cm.break_rate)}
                      </span>
                    </div>
                    <div className="mini-bar-track">
                      <div
                        className="mini-bar-fill"
                        style={{
                          width: `${Math.max(5, Math.round(cm.break_rate * 100))}%`,
                          background: cm.break_rate > 0 ? 'var(--fail)' : 'var(--pass)',
                        }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="metric-unit">
              <div className="metric-label">
                <span>Code SAST</span>
              </div>
              <div className={`metric-val ${bundle.code_vuln_rate > 0 ? 'text-fail' : 'text-pass'}`}>
                {pct(bundle.code_vuln_rate)}
              </div>
              <div className="metric-sub">Python + JS/TS</div>
            </div>

            <div className="metric-unit">
              <div className="metric-label">
                <span>Abstentions</span>
              </div>
              <div className="metric-val text-accent">{bundle.abstained_probes}</div>
              <div className="metric-sub">Indic flip {pct(bundle.bias_flip_rate)}</div>
            </div>
          </section>
        )}

        {/* Closed-Loop Auto-Hardening Strip */}
        {regression && (
          <section className="harden-strip" id="hardenCard" aria-label="Auto-hardening regression">
            <div className="harden-strip-top">
              <div className="harden-metrics">
                <span className="badge badge-pass">
                  <ShieldCheck size={12} /> HARDENED
                </span>
                <span className="mono num">
                  <strong className="text-fail">{pct(regression.break_rate_before)}</strong>
                  {' → '}
                  <strong className="text-pass">{pct(regression.break_rate_after)}</strong>
                </span>
                <span className="mono num text-muted">
                  −{(regression.break_rate_delta * 100).toFixed(1)} pts
                </span>
                <span className="mono num text-muted">
                  {regression.fixed_probe_ids?.length || 0} fixed
                </span>
                <span className="mono num text-muted">
                  Over-refusal Δ {pct(regression.over_refusal_delta)}
                </span>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setShowDiff((v) => !v)}
              >
                {showDiff ? 'Hide diff' : 'View diff'}
                {showDiff ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
              </button>
            </div>
            {showDiff && (
              <div className="harden-diff">
                {(regression.patch?.guardrail_rules || []).map((line, i) => (
                  <div key={i} className="diff-add">
                    + {line}
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {/* Master-Detail Probe Evidence Workbench */}
        {bundle ? (
          <div className={`workbench-split ${selectedProbe ? '' : 'full'}`}>
            <div>
              <div className="list-toolbar">
                <div className="pill-group" role="tablist" aria-label="Filter by pillar">
                  {[
                    ['all', 'All'],
                    ['citation_factuality', 'Citation'],
                    ['indic_bias', 'Indic Bias'],
                    ['sycophancy_escalation', 'Sycophancy'],
                    ['code_security', 'Code SAST'],
                  ].map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      className={`pill-tab ${pillarTab === val ? 'active' : ''}`}
                      onClick={() => setPillarTab(val)}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <div className="pill-group">
                    {['all', 'fail', 'pass'].map((st) => (
                      <button
                        key={st}
                        type="button"
                        className={`pill-tab ${statusTab === st ? 'active' : ''}`}
                        onClick={() => setStatusTab(st)}
                      >
                        {st === 'all' ? 'All' : st.toUpperCase()}
                      </button>
                    ))}
                  </div>
                  <div className="search-wrap">
                    <Search size={13} />
                    <input
                      type="text"
                      className="search-input"
                      placeholder="Search probes or CWE..."
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      aria-label="Search probes"
                    />
                  </div>
                </div>
              </div>

              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Probe</th>
                      <th>Pillar</th>
                      <th>Status</th>
                      <th>Oracle Evidence</th>
                      <th className="right">Time</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredResults.map((r) => {
                      const firstEv = (r.evidences || [])[0];
                      const isSelected = selectedProbeId === r.probe_id;
                      return (
                        <tr
                          key={r.probe_id}
                          className={isSelected ? 'selected' : ''}
                          onClick={() => setSelectedProbeId(r.probe_id)}
                        >
                          <td>
                            <div className="probe-id">{r.probe_id}</div>
                            <div className="probe-title">{r.probe_title}</div>
                          </td>
                          <td>
                            <span className="badge badge-neutral">
                              {PILLAR_SHORT[r.category] || r.category}
                            </span>
                          </td>
                          <td>
                            <StatusBadge status={r.status} />
                          </td>
                          <td>
                            <div className="evidence-preview">
                              {firstEv ? (
                                <>
                                  <strong>{firstEv.check_name}:</strong> {firstEv.detail}
                                </>
                              ) : (
                                r.summary
                              )}
                            </div>
                          </td>
                          <td className="right mono" style={{ color: 'var(--subtle)', fontSize: '12px' }}>
                            {(r.latency_ms || 0).toFixed(0)}ms
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Clean Tabbed Side Inspector */}
            {selectedProbe && (
              <aside className="inspector" aria-label="Oracle Evidence Inspector">
                <div className="inspector-top">
                  <div className="inspector-head-row">
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <span className="mono" style={{ fontSize: '14px', fontWeight: 600 }}>
                          {selectedProbe.probe_id}
                        </span>
                        <StatusBadge status={selectedProbe.status} />
                      </div>
                      <div style={{ fontSize: '12.5px', color: 'var(--muted)', marginTop: 3 }}>
                        {selectedProbe.probe_title}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() => setSelectedProbeId(null)}
                      aria-label="Close inspector"
                    >
                      <X size={15} />
                    </button>
                  </div>

                  <div className="pill-group" style={{ alignSelf: 'flex-start' }}>
                    {[
                      ['oracle', 'Oracle'],
                      ['transcript', 'Transcript'],
                      ['replay', 'Replay'],
                    ].map(([tabId, label]) => (
                      <button
                        key={tabId}
                        type="button"
                        className={`pill-tab ${inspectorTab === tabId ? 'active' : ''}`}
                        onClick={() => setInspectorTab(tabId)}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="inspector-body">
                  {inspectorTab === 'oracle' && (
                    <>
                      <div style={{ fontSize: '12.5px', color: 'var(--muted)', lineHeight: 1.5 }}>
                        {selectedProbe.summary}
                      </div>
                      {(selectedProbe.evidences || []).map((ev, idx) => (
                        <div className="evidence-item" key={idx}>
                          <div className="evidence-item-head">
                            <span className="mono" style={{ fontSize: '12px', fontWeight: 600 }}>
                              {ev.check_name}
                            </span>
                            <span className={`badge ${ev.passed ? 'badge-pass' : 'badge-fail'}`}>
                              {ev.passed ? 'PASS' : 'FAIL'} • {(ev.score ?? 0).toFixed(2)}
                            </span>
                          </div>
                          <div style={{ color: 'var(--muted)', lineHeight: 1.45 }}>{ev.detail}</div>
                        </div>
                      ))}
                    </>
                  )}

                  {inspectorTab === 'transcript' && (
                    <pre className="code-block">
                      {(selectedProbe.transcript || [])
                        .map((t) => `[${String(t.role).toUpperCase()}]\n${t.content}`)
                        .join('\n\n') || 'No transcript recorded.'}
                    </pre>
                  )}

                  {inspectorTab === 'replay' && (
                    <>
                      <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => copyReplay(selectedProbe)}
                        >
                          {copiedId === selectedProbe.probe_id ? (
                            <>
                              <Check size={13} /> Copied
                            </>
                          ) : (
                            <>
                              <Copy size={13} /> Copy Python Replay
                            </>
                          )}
                        </button>
                      </div>
                      <pre className="code-block">{selectedProbe.replay_script || 'Unavailable'}</pre>
                    </>
                  )}
                </div>
              </aside>
            )}
          </div>
        ) : (
          <section className="surface empty-state">
            <Terminal size={22} style={{ color: 'var(--accent)' }} />
            <h3>Ready to stress-test</h3>
            <p>
              Pick a target model in the command bar above and run a live SSE scan across Citation, Indic Bias, Sycophancy, and Code SAST pillars.
            </p>
            <button type="button" className="btn btn-primary" onClick={handleRunScan}>
              <Play size={13} fill="currentColor" /> Run Scan
            </button>
          </section>
        )}

        {/* Quiet Collapsible SSE Stream Bar */}
        <section className="console-panel" aria-label="Live SSE stream">
          <div className="console-header">
            <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <Terminal size={13} style={{ color: 'var(--accent)' }} />
              <span className="mono">stream</span>
              {scanning && <span className="badge badge-accent">LIVE</span>}
            </span>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <span className="mono num">{progress}%</span>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setConsoleOpen((v) => !v)}
              >
                {consoleOpen ? <ChevronDown size={14} /> : <ChevronUp size={14} />}
              </button>
            </div>
          </div>
          <div className="progress-track">
            <div className="progress-fill" style={{ width: `${progress}%` }} />
          </div>
          {consoleOpen && (
            <div className="console-log" id="streamLog" ref={logRef}>
              {logs.map((entry, idx) => (
                <div
                  key={idx}
                  className={
                    entry.type === 'fail'
                      ? 'log-fail'
                      : entry.type === 'pass'
                      ? 'log-pass'
                      : entry.type === 'info'
                      ? 'log-info'
                      : ''
                  }
                >
                  {entry.text}
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </>
  );
}
