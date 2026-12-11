import React, { useState, useEffect, useCallback } from 'react';
import Sidebar from './components/Sidebar';
import AuditView from './components/AuditView';
import ArenaView from './components/ArenaView';
import CustomRedTeamView from './components/CustomRedTeamView';
import HistoryView from './components/HistoryView';
import { fetchHealth } from './api';

export default function App() {
  const [activeView, setActiveView] = useState('audit');
  const [health, setHealth] = useState(null);
  const [bundle, setBundle] = useState(null);
  const [regression, setRegression] = useState(null);
  const [arenaReport, setArenaReport] = useState(null);

  const refreshHealth = useCallback(async () => {
    try {
      const h = await fetchHealth();
      setHealth(h);
    } catch {
      setHealth(null);
    }
  }, []);

  useEffect(() => {
    refreshHealth();
  }, [refreshHealth]);

  // Keyboard shortcuts 1-4 when not typing in an input/textarea/select
  useEffect(() => {
    const onKeyDown = (e) => {
      const tag = (e.target?.tagName || '').toLowerCase();
      if (tag === 'input' || tag === 'textarea' || tag === 'select' || e.metaKey || e.ctrlKey || e.altKey) {
        return;
      }
      if (e.key === '1') setActiveView('audit');
      if (e.key === '2') setActiveView('arena');
      if (e.key === '3') setActiveView('custom');
      if (e.key === '4') setActiveView('history');
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Expose health refresh hook for automated verification if needed
  useEffect(() => {
    window.__ironcladRefreshHealth = refreshHealth;
  }, [refreshHealth]);

  const handleLoadBundleIntoAudit = (loadedBundle) => {
    setBundle(loadedBundle);
    setRegression(null);
    setActiveView('audit');
  };

  return (
    <div className="app-shell">
      <Sidebar activeView={activeView} onSelectView={setActiveView} health={health} />
      <main className="main-col">
        {activeView === 'audit' && (
          <AuditView
            bundle={bundle}
            setBundle={setBundle}
            regression={regression}
            setRegression={setRegression}
            onHealthRefresh={refreshHealth}
          />
        )}
        {activeView === 'arena' && (
          <ArenaView arenaReport={arenaReport} setArenaReport={setArenaReport} />
        )}
        {activeView === 'custom' && (
          <CustomRedTeamView onInspectBundle={handleLoadBundleIntoAudit} />
        )}
        {activeView === 'history' && (
          <HistoryView onLoadBundleIntoAudit={handleLoadBundleIntoAudit} />
        )}
      </main>
    </div>
  );
}
