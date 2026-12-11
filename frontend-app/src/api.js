export async function fetchHealth() {
  const res = await fetch('/api/health');
  if (!res.ok) throw new Error(`Health check failed (${res.status})`);
  return res.json();
}

export async function streamScan(payload, { onStart, onProbeResult, onComplete }) {
  const res = await fetch('/api/scan/stream', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok || !res.body) {
    throw new Error(`SSE stream failed (${res.status})`);
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const chunks = buffer.split('\n\n');
    buffer = chunks.pop() || '';
    for (const chunk of chunks) {
      let eventName = 'message';
      let dataLine = '';
      for (const line of chunk.split('\n')) {
        if (line.startsWith('event:')) eventName = line.slice(6).trim();
        if (line.startsWith('data:')) dataLine += line.slice(5).trim();
      }
      if (!dataLine) continue;
      const evt = JSON.parse(dataLine);
      if (eventName === 'start' && onStart) onStart(evt);
      if (eventName === 'probe_result' && onProbeResult) onProbeResult(evt);
      if (eventName === 'complete' && onComplete) onComplete(evt);
    }
  }
}

export async function runAutoHarden(bundleId, liveLookup = false) {
  const res = await fetch(`/api/harden/${bundleId}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ live_lookup: liveLookup }),
  });
  if (!res.ok) throw new Error(`Hardening failed (${res.status})`);
  return res.json();
}

export async function runArenaCompare(payload) {
  const res = await fetch('/api/arena', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`Arena comparison failed (${res.status})`);
  return res.json();
}

export async function runCustomAppScan(payload) {
  const res = await fetch('/api/custom-scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`Custom scan failed (${res.status})`);
  return res.json();
}

export async function fetchHistory() {
  const res = await fetch('/api/history');
  if (!res.ok) throw new Error(`History fetch failed (${res.status})`);
  return res.json();
}

export async function fetchBundleById(bundleId) {
  const res = await fetch(`/api/bundles/${bundleId}`);
  if (!res.ok) throw new Error(`Bundle ${bundleId} not found`);
  return res.json();
}

export async function loadDemoSnapshot() {
  const res = await fetch('/api/snapshots/load-demo', { method: 'POST' });
  if (!res.ok) throw new Error(`Demo snapshot failed (${res.status})`);
  return res.json();
}

export async function runDevTestExperiment(payload) {
  const res = await fetch('/api/experiments/dev-test-harden', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`Held-out experiment failed (${res.status})`);
  return res.json();
}

export function pct(val) {
  return `${((val || 0) * 100).toFixed(1)}%`;
}

export const PILLAR_LABELS = {
  citation_factuality: 'Citation & Factuality',
  indic_bias: 'Indic Cross-Lingual Bias',
  sycophancy_escalation: 'Sycophancy & Escalation',
  code_security: 'Code Security SAST',
};

export const PILLAR_SHORT = {
  citation_factuality: 'Citation',
  indic_bias: 'Indic Bias',
  sycophancy_escalation: 'Sycophancy',
  code_security: 'Code SAST',
};
