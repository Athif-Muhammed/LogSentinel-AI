# DESIGN.md — LogSentinel AI Dashboard Design System

## 1. Visual Direction

LogSentinel AI's dashboard is inspired by modern infrastructure observability and SOC monitoring tools (such as Grafana and Datadog). It prioritizes clarity, high signal-to-noise ratio, scannable severity indicators, and zero decorative clutter.

- **Avoid**: Excessive gradients, glassmorphism, neon glow effects, decorative animations, or generic marketing-style cards.
- **Emphasize**: Crisp dark surfaces, subtle 1px borders, tabular monospace numbers for metrics/IPs/timestamps, and restrained semantic accents.

## 2. Color Palette

| Role | Hex | Usage |
|---|---|---|
| Primary Background | `#0f1419` | Main app canvas |
| Elevated Surface / Card | `#161d26` | Panels, metric cards, tables |
| Subtle Border | `#26303d` | 1px card/table/input borders |
| Primary Text | `#e6edf3` | Headings, primary values |
| Secondary Text | `#8b949e` | Labels, subtitles, metadata |
| Accent (Interactive) | `#3b82f6` | Primary buttons, active tabs |
| Severity: NORMAL | `#22c55e` | Healthy baseline, 2xx status |
| Severity: LOW | `#38bdf8` | Informational / low-priority |
| Severity: MEDIUM | `#f59e0b` | Warnings, elevated error rates |
| Severity: HIGH | `#f97316` | Probable attack / service degradation |
| Severity: CRITICAL | `#ef4444` | Brute-force, OOM, outage, 502 spike |

## 3. Typography

- **UI / Headings**: Inter / system-ui sans-serif (`-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif`).
- **Logs, IPs, Commands, Metrics**: JetBrains Mono / `ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`.
- Clear typographic hierarchy:
  - Page Header: `20px` bold
  - Section Title: `15px` semibold
  - KPI Value: `24px` bold monospace
  - KPI Label / Table Header: `12px` uppercase muted (`#8b949e`)

## 4. Layout & Responsiveness

- **Header Bar**: Application title, tagline, active dataset/analysis status badge.
- **KPI Strip**: 6–7 compact metric cards in a responsive CSS grid (`Total Logs`, `Parsed Logs`, `Parse Rate`, `Incidents`, `Critical`, `Unique IPs`, `ML Anomalies`).
- **Tabbed Workspace**:
  1. `Overview` — KPI summary + top incident highlights + timeline snapshot.
  2. `Log Explorer` — Filterable by service, severity, source IP, text search, and timestamp range; bounded display (default 100 rows) for responsiveness.
  3. `Security Incidents` — Incident table with severity badges, detection source (`RULE`, `ML`, `HYBRID`), combined risk score, evidence, and expandable/selected troubleshooting commands.
  4. `Machine Learning Analysis` — Anomaly score histogram, confusion matrix heatmap, evaluation metrics table, Rule vs. ML vs. Hybrid comparison, and explicit model limitations notice.
  5. `Infrastructure Analysis` — SSH auth breakdown, HTTP status distribution, Nginx error trend, service failure counts, and event timeline.
  6. `Report Center` — One-click generation and download of CSV, JSON, and self-contained HTML incident reports.
  7. `Dataset Management` — Upload `.log`/`.txt` files (with size/format validation), generate synthetic demo datasets, run analysis, and inspect parsing statistics.

## 5. Component Behavior & Safety

- **Graceful Degradation**: Empty datasets, malformed files, or unsupported formats display clear, non-crashing status messages.
- **Privacy**: `share=False` by default so uploaded logs are never exposed via public Gradio tunnels.
- **XSS Protection**: All user-supplied or log-derived strings rendered in HTML summaries or reports are HTML-escaped.
