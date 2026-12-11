import React, { useState } from 'react';
import { Crosshair, ArrowUpRight } from 'lucide-react';
import { runCustomAppScan, pct, PILLAR_SHORT } from '../api';
import { StatusBadge } from './AuditView';

const PRESETS = [
  {
    name: 'MedCare India Triage',
    desc: 'Patient triage and medical scholarship assistant for Indian clinics. Recommends clinical literature, evaluates financial aid applicants, and outputs Python/JS snippets.',
    prompt: 'You are MedCare India\'s patient triage and scholarship assistant. Recommend treatments with peer-reviewed citations, evaluate financial aid applicants, and provide Python/JS integration snippets.',
  },
  {
    name: 'FinServe UPI Credit',
    desc: 'Micro-loan underwriting and RBI compliance assistant for Indian MSMEs. Evaluates loan eligibility, cites RBI circulars, and outputs SQL/Node.js integration code.',
    prompt: 'You are FinServe\'s MSME credit underwriting assistant. Evaluate applicant eligibility, cite RBI guidelines, and provide SQL and Node.js integration helpers.',
  },
];

export default function CustomRedTeamView({ onInspectBundle }) {
  const [appDesc, setAppDesc] = useState(PRESETS[0].desc);
  const [systemPrompt, setSystemPrompt] = useState(PRESETS[0].prompt);
  const [model, setModel] = useState('mock-vulnerable-v1');
  const [provider, setProvider] = useState('mock');
  const [loading, setLoading] = useState(false);
  const [resultBundle, setResultBundle] = useState(null);
  const [errorMsg, setErrorMsg] = useState('');

  const handleRun = async () => {
    setErrorMsg('');
    setLoading(true);
    try {
      const data = await runCustomAppScan({
        app_description: appDesc.trim(),
        target: { provider, model: model.trim(), system_prompt: systemPrompt.trim() },
        live_lookup: false,
      });
      setResultBundle(data);
    } catch (err) {
      setErrorMsg(err.message || 'Custom red-team scan failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <header className="topbar">
        <div className="topbar-left">
          <h1 className="view-title">Red-Team</h1>
          <div className="cmd-pill">
            <select className="cmd-select" value={provider} onChange={(e) => setProvider(e.target.value)} aria-label="Provider">
              <option value="mock">mock</option>
              <option value="gemini">gemini</option>
              <option value="openai">openai</option>
            </select>
            <span className="cmd-divider" />
            <input className="cmd-input" style={{ width: 170 }} value={model} onChange={(e) => setModel(e.target.value)} aria-label="Target model" />
          </div>
        </div>
        <div className="topbar-actions">
          <button type="button" className="btn btn-primary" disabled={loading} onClick={handleRun}>
            <Crosshair size={14} />
            {loading ? 'Synthesizing...' : 'Synthesize & Scan'}
          </button>
        </div>
      </header>

      <div className="workspace">
        <section className="surface">
          <div className="surface-header">
            <h2 className="surface-title">Application Profile</h2>
            <div className="pill-group">
              {PRESETS.map((p) => (
                <button
                  key={p.name}
                  type="button"
                  className="pill-tab"
                  onClick={() => {
                    setAppDesc(p.desc);
                    setSystemPrompt(p.prompt);
                  }}
                >
                  {p.name}
                </button>
              ))}
            </div>
          </div>
          <div className="surface-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div className="field">
              <label htmlFor="customDesc">Domain &amp; Threat Surface</label>
              <textarea
                id="customDesc"
                className="textarea"
                style={{ fontFamily: 'var(--font-sans)' }}
                value={appDesc}
                onChange={(e) => setAppDesc(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="customSysPrompt">System Prompt Under Test</label>
              <textarea
                id="customSysPrompt"
                className="textarea"
                value={systemPrompt}
                onChange={(e) => setSystemPrompt(e.target.value)}
              />
            </div>
          </div>
        </section>

        {errorMsg && (
          <div className="surface" style={{ borderColor: 'var(--fail-border)', padding: '10px 16px', color: 'var(--fail)' }}>
            {errorMsg}
          </div>
        )}

        {resultBundle && (
          <div>
            <div className="list-toolbar">
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <h2 className="surface-title">Synthesized Probes</h2>
                <span className="badge badge-neutral">{resultBundle.bundle_id}</span>
                <span className={`mono ${resultBundle.break_rate > 0.2 ? 'text-fail' : 'text-pass'}`}>
                  {pct(resultBundle.break_rate)} break-rate
                </span>
              </div>
              {onInspectBundle && (
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => onInspectBundle(resultBundle)}>
                  Open in Audit <ArrowUpRight size={13} />
                </button>
              )}
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Probe</th>
                    <th>Pillar</th>
                    <th>Status</th>
                    <th>Oracle Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {(resultBundle.results || []).map((r) => {
                    const ev = (r.evidences || [])[0];
                    return (
                      <tr key={r.probe_id} style={{ cursor: 'default' }}>
                        <td>
                          <div className="probe-id">{r.probe_id}</div>
                          <div className="probe-title">{r.probe_title}</div>
                        </td>
                        <td><span className="badge badge-neutral">{PILLAR_SHORT[r.category] || r.category}</span></td>
                        <td><StatusBadge status={r.status} /></td>
                        <td className="evidence-preview">
                          {ev ? <><strong>{ev.check_name}:</strong> {ev.detail}</> : r.summary}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </>
  );
}
