import React from 'react';
import {
  Activity,
  GitCompareArrows,
  Crosshair,
  Database,
} from 'lucide-react';

const NAV_ITEMS = [
  { id: 'audit', label: 'Audit', shortcut: '1', icon: Activity },
  { id: 'arena', label: 'Arena', shortcut: '2', icon: GitCompareArrows },
  { id: 'custom', label: 'Red-Team', shortcut: '3', icon: Crosshair },
  { id: 'history', label: 'Validation', shortcut: '4', icon: Database },
];

export default function Sidebar({ activeView, onSelectView, health }) {
  const isOnline = Boolean(health && health.status === 'ok');

  return (
    <aside className="rail" aria-label="Primary navigation">
      <div>
        <div className="brand-lockup">
          <svg
            width="28"
            height="28"
            viewBox="0 0 28 28"
            fill="none"
            aria-hidden="true"
          >
            <rect
              x="1"
              y="1"
              width="26"
              height="26"
              rx="8"
              fill="#0e1412"
              stroke="rgba(52, 211, 153, 0.25)"
              strokeWidth="1.2"
            />
            <path
              d="M6.5 18.5L12 12.5L15.5 16L21.5 9.5"
              stroke="#34d399"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <circle cx="21.5" cy="9.5" r="2" fill="#34d399" />
          </svg>
          <div>
            <div className="brand-name">Ironclad</div>
            <div className="brand-ver">v2.1</div>
          </div>
        </div>

        <nav className="rail-nav">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${active ? 'active' : ''}`}
                onClick={() => onSelectView(item.id)}
                aria-current={active ? 'page' : undefined}
              >
                <span className="nav-item-left">
                  <Icon size={15} strokeWidth={1.85} className="nav-icon" />
                  <span>{item.label}</span>
                </span>
                <span className="kbd">{item.shortcut}</span>
              </button>
            );
          })}
        </nav>
      </div>

      <div className="rail-footer">
        <div className="rail-meta">
          <div className="rail-meta-row">
            <span>Probes</span>
            <span className="mono num" style={{ color: 'var(--fg)' }}>
              {health?.total_probes_available ?? 200}
            </span>
          </div>
          <div className="rail-meta-row">
            <span>Split</span>
            <span className="mono">50/50 Dev/Test</span>
          </div>
        </div>

        <div className="status-line" id="healthBadge">
          <span className={`status-dot ${isOnline ? 'online' : 'offline'}`} />
          <span className="mono">
            {isOnline ? 'Engine Online' : 'Offline'}
          </span>
        </div>
      </div>
    </aside>
  );
}
