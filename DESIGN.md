# Ironclad — Design System (`DESIGN.md`)

## 1. Discovery & Surface Mode
- **Artifact Type:** Developer Security & GenAI Evaluation Workbench (Operate Mode — per `impeccable/operate.md` and `frontend-design-deslop`).
- **Audience:** ML safety engineers, security auditors, and AI evaluation researchers running deterministic stress-tests, reviewing oracle evidence, and verifying closed-loop auto-hardening regressions.
- **Brand Adjectives:** Surgical, Calm, Dense, Authoritative, Tactile.
- **Aesthetic Essence:** Obsidian Instrument Panel (warm carbon surfaces, 1px hairline structure, tabular precision, signal-amber action focus).
- **Signature Move:** Split-pane master-detail **Oracle Evidence Inspector** paired with a single-row hairline **Unified Telemetry Strip** and a docked **Live SSE Execution Console** — eliminating generic floating KPI card grids and allowing engineers to filter, inspect deterministic oracle traces, and copy replay scripts without losing context.

## 2. Typography
- **Primary UI Sans:** `IBM Plex Sans` (self-hosted via `@fontsource/ibm-plex-sans`, weights 400, 500, 600).
- **Data / Code / Identifiers:** `IBM Plex Mono` (self-hosted via `@fontsource/ibm-plex-mono`, weights 400, 500, 600) — used strictly for probe IDs, CWE identifiers, SSE logs, diffs, and numeric telemetry (`font-variant-numeric: tabular-nums`).
- **Scale:** Fixed `rem` Operate-mode scale (ratio ~1.15–1.2):
  - `11px` (`0.6875rem`): uppercase table column headers & micro metadata
  - `12px` (`0.75rem`): dense badges, monospace IDs, terminal log lines
  - `13px` (`0.8125rem`): secondary labels, form controls, filter chips
  - `14px` (`0.875rem`): body & table cells
  - `16px` (`1rem`): section headers
  - `20px` (`1.25rem`): view title
  - `26px` (`1.625rem`): telemetry strip primary figures (tabular numerals)

## 3. Color System (OKLCH, Designed Dark Mode)
- **Neutral Stack (Elevation by Lightness, No Pure Black/White):**
  - `--bg`: `oklch(0.145 0.006 250)` (`#0e1012`) — canvas
  - `--rail`: `oklch(0.165 0.006 250)` (`#131619`) — left navigation rail
  - `--surface`: `oklch(0.19 0.007 250)` (`#191c20`) — panels & workbench surfaces
  - `--surface-2`: `oklch(0.22 0.008 250)` (`#20242a`) — hover states, table headers, inputs
  - `--border`: `oklch(0.27 0.008 250)` (`#2c3138`) — 1px structural hairlines
  - `--border-strong`: `oklch(0.36 0.01 250)` (`#3f4650`) — focus & active borders
- **Ink (WCAG AA >= 4.5:1):**
  - `--fg`: `oklch(0.94 0.005 250)` (`#eceef0`)
  - `--muted`: `oklch(0.70 0.01 250)` (`#9da5b0`)
  - `--subtle`: `oklch(0.56 0.01 250)` (`#737c88`)
- **Single Brand Accent (Uncontested Territory — Signal Amber, Zero Indigo/Purple/Neon Cyan):**
  - `--accent`: `oklch(0.73 0.16 58)` (`#e58a2c`)
  - `--accent-hover`: `oklch(0.78 0.16 58)` (`#f0993c`)
  - `--accent-fg`: `oklch(0.14 0.01 58)` (`#120e09`)
- **Desaturated Semantic States (Always Paired with Icons/Text):**
  - `--pass`: `oklch(0.72 0.13 155)` (`#3db37c`)
  - `--fail`: `oklch(0.66 0.16 24)` (`#de5c50`)
  - `--warn`: `oklch(0.78 0.13 82)` (`#d9a638`)
  - `--info`: `oklch(0.70 0.10 235)` (`#609cd1`)

## 4. Layout, Radii, Elevation & Motion
- **Radii:** Max two values — `6px` (`--radius-sm`) for buttons, inputs, badges; `8px` (`--radius-md`) for containers and panels.
- **Elevation:** Flat 1px hairline borders + lightness steps only. Never stack diffuse drop shadows with borders.
- **Button Hierarchy:** Ranked strictly by importance (1 Primary solid `--accent`, Secondary neutral `--surface-2` with border, Ghost transparent) — never colored by rainbow meaning.
- **Motion:** 150ms–200ms `cubic-bezier(0.16, 1, 0.3, 1)` transitions on state changes only; respects `prefers-reduced-motion`. Zero orchestrated entrance fades or decorative animations.

## 5. Anti-AI-Slop Self-Audit
- Zero Inter/Roboto/Arial/system-ui primary typography (self-hosted IBM Plex Sans + Mono).
- Zero purple/indigo/cyan gradients, neon glows, or gradient text.
- Zero nested cards, zero side-tab accent borders, zero eyebrow/kicker labels, zero icon-tile-above-heading grids, zero decorative glassmorphism, zero pulsing static dots.
- Full component state coverage (default, hover, focus-visible, active, disabled, loading, empty, error) and WCAG 2.2 AA contrast.
