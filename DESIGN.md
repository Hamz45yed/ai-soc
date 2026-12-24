# Design system — Sable

Sable is an operate-mode surface: an analyst uses it under pressure, often on a wide monitor in a dim room. The interface is a working SIEM first; the visual world shows up through type, palette, density and two signature moves — the **shift tape** and the **evidence rail**.

## World and identity

- **Scene:** a night-shift SOC desk. The screen is the main light source, so the surface is dark — but pine-tinted, not neutral black, and warm, not neon.
- **Palette strategy:** committed dark ground. Deep pine ink for chrome and canvas, a slightly lifted green-grey for panels, bone text, and lamp amber as the single action/attention accent. Iris is reserved for Sable's AI surfaces so an AI contribution is never confused with severity or a primary action.
- **Type:** Schibsted Grotesk Variable for interface and headings (tight tracking on display sizes); JetBrains Mono Variable for IDs, IP addresses, timestamps, counts and JSON. No decorative display face, no gradients.
- **Logo:** a watchful eye over a small perch, drawn as strokes in `apps/web/src/components/Mark.tsx`; the T3 Code project icon lives in `assets/icon.svg`.

## Tokens

Defined in `apps/web/src/styles/tokens.css`.

| Role | Token | Value |
| --- | --- | --- |
| Canvas | `--bg` | `#0b1512` |
| Deep chrome | `--bg-deep` | `#07100e` |
| Panel | `--surface` | `#0f1a17` |
| Raised / control | `--surface-2` | `#14231f` |
| Hover raised | `--surface-3` | `#1a2d27` |
| Inset field | `--inset` | `#091310` |
| Hairline | `--line` | `#20322b` |
| Strong hairline | `--line-strong` | `#2e453c` |
| Primary text | `--text` | `#f2eee3` |
| Secondary text | `--text-2` | `#b9c3ba` |
| Muted text | `--text-3` | `#94a39a` |
| Action accent | `--accent` | `#f5c56b` |
| Action accent strong | `--accent-strong` | `#ffd78a` |
| AI accent | `--ai` | `#b9a8ff` |
| AI text | `--ai-text` | `#cbbfff` |
| Critical | `--critical` | `#ff766a` |
| High | `--high` | `#ff9f6b` |
| Medium | `--medium` | `#e8d277` |
| Low | `--low` | `#8ac2ab` |
| Healthy | `--ok` | `#74d7ac` |
| Info | `--info` | `#8fbde6` |

Radii: 8–9px for controls, 12–14px for small surfaces and the KPI strip, 16px for panels, 999px for pills. Elevation is declared once per popover (palette, dialog, toast) with a border plus shadow. Panels use a border only.

Severity colors carry meaning only: they appear on severity dots/labels, chart segments, verdict pills (verdicts borrow meaning-adjacent colors), risk pills and the confirmation dialog. AI surfaces use iris borders/tints (`#101a1c` ground, `--ai-line`, `--ai-soft`). Nothing is glassy or glowing.

## Typography scale

| Use | Size / weight | Notes |
| --- | --- | --- |
| Page title | 30px / 600, tracking -0.032em | 26px on small screens |
| Detail title | 32px / 600, tracking -0.032em, max 38ch | 26px on small screens |
| Section / panel title | 15.5px / 600 | Icons 17px when paired |
| AI brief headline | 21px / 600, tracking -0.025em | Balanced text |
| KPI value | 31px / 600, tabular | Unit 14px muted |
| Body copy | 13.5–15px, line-height 1.55–1.65 | Assessment summary 15px |
| Table text | 13.5px title / 11.5–12.5px metadata | Alerts table min-width 980px, scrolls on small screens |
| Micro / mono | 10–11.5px | IDs, timestamps, chips, counts |

Body text measure stays under ~75ch inside alerts and briefs; page subtitles cap at 72ch. Uppercase tracking is not used for headings. Sidebar group labels are plain sentence case.

## Layout

- Fixed 244px sidebar on desktop; off-canvas at ≤980px with a backdrop and a menu button in the top bar.
- Sticky 60px top bar with current section, command-palette trigger (`Ctrl/Cmd + K`), mode pill, sync, avatar.
- Max content width 1560px, 26px/32px desktop padding, 14px mobile padding.
- Overview: KPI strip → 1.72fr / 1fr grid. The shift-tape panel and "Needs your judgment" live on the left; Sable's read, active investigations and tactic pressure on the right. Below 1240px the side column becomes a two-up row; below 760px everything stacks.
- Alert and case detail: 1.68fr / 1fr grid with a sticky context rail on desktop; rail becomes a two-column row below 1180px and stacks below 760px.
- Copilot: chat panel + 290px context rail inside a viewport-height panel; rail hides below 1080px.

## Signature elements

### Shift tape (`ShiftTape`)

A stacked bar strip of 24 hourly buckets (or 7 daily buckets) with four severity segments, a shared grid, hover/focus inspection, and a tooltip that names the window and counts. Bars are thin, centred and grow from the baseline on load. Amber is used for the volume total only in prose; the chart itself uses severity colors. This replaces a generic area chart with a compact, information-dense shift read.

### Evidence rail (`AlertDetail`)

Evidence is a chronological rail from earliest to latest. Each item is anchored by `E1…En`. Every reasoning bullet cites specific evidence IDs as buttons; clicking one scrolls to the item, highlights it for ~2 seconds and focuses its card. The alert's right rail summarises agent, rule, MITRE mapping and key copyable artifacts, with a linked case card.

### Human-in-the-loop dialog

High-risk actions (host isolation) and any action marked high risk by the model open a native `<dialog>` confirmation with title, proposed action description, target, risk and exactly what will happen in demo vs. live mode. Medium/low actions still require an explicit Approve press but do not need a dialog. Every decision shows its recorded status, result, actor and timestamp.

## Components

- **Buttons:** primary is amber fill with ink text; secondary is raised surface with a strong hairline; ghost is text-only; AI is iris-tinted with an iris hairline; danger is coral fill. 36px default, 30px small, 40px large. One primary action per header region.
- **Pills and chips:** verdict pills carry a dot and confidence; risk pills carry risk level; status is a dot + label (not a pill); group tags and technique IDs are chips; synthetic vs. live data is always a mono source pill.
- **Tables:** alert queue rows are clickable (plus keyboard Enter/Space and a real link on the title), selectable with a header checkbox supporting indeterminate state, with a bulk action bar that appears only on selection. Empty, error, loading skeleton and refreshing states are designed.
- **Fields:** search inputs use an inset background with an amber focus border; selects are native `<select>` inside a styled wrapper with chevrons; checkbox is custom-styled for the dark theme.
- **Toasts:** bottom-right stack, max four visible, tone-coded icon, auto-dismiss 5s (7s for errors), manual close, `aria-live="polite"`.
- **Command palette:** centered overlay at 12vh, grouped results (Pages, Alerts, Investigations), keyboard up/down/enter/escape, debounced server search, quick "needs a decision" alerts when empty.
- **Charts:** no chart library. The shift tape and tactic bars are hand-built SVG/CSS, avoiding progress rings and sparklines.

## Motion

- Page entrance: opacity + 7px translate over 0.42s `cubic-bezier(0.16, 1, 0.3, 1)`.
- Tape bars grow in sequence with a 16ms stagger; bar hover dims sibling columns.
- Dialogs/palette/toasts enter from 8–10px translate + slight scale over 0.24–0.32s.
- Copilot typing uses three bouncing iris dots. No looping decorative motion.
- Everything collapses to ~0.01ms under `prefers-reduced-motion: reduce`; programmatic scrolling uses `auto` in that mode.

## Accessibility and resilience

- Visible 2px amber focus outline on interactive elements; rows and tape bars are keyboard reachable.
- Text contrast was chosen for AA on the surfaces above; muted text is used for metadata only.
- Dialog handles Escape and backdrop click, disables while busy, and uses `aria-labelledby` / `aria-describedby`.
- Charts expose an aria-label per bar with the time window and all four counts; the legend uses both color and text.
- Markdown from the model is rendered without raw HTML and remote images are blocked; internal links use the SPA router.
- Semantic `<table>`, `<caption class="sr-only">`, `<ol>` for timelines and ordered reasoning; skip link to main content; `aria-live` for toasts and typing state.
- Empty, error, loading and overlong content states exist on every data surface; text uses wrapping or clamping rather than clipping interactive controls.
- Demo content with long hostnames, titles and messages is handled with `min-width: 0`, ellipsis, line clamps or wraps, and `overflow-wrap: anywhere` in prose.

## Files

- `apps/web/src/styles/tokens.css` — design tokens
- `apps/web/src/styles/base.css` — reset, controls, pills, panels, markdown, dialog, skeletons
- `apps/web/src/styles/shell.css` — app shell, sidebar, top bar, command palette, toasts
- `apps/web/src/styles/overview.css` — shift brief, KPI strip, shift tape, Sable's read, cases, tactics
- `apps/web/src/styles/alerts.css` — queue, tables, alert workspace, evidence rail, case detail elements
- `apps/web/src/styles/pages.css` — investigations list, copilot, Wazuh page, responsive adjustments

## Known trade-offs

- The tape's 24h bucket labels are formatted in the viewer's local timezone from server ISO boundaries; hour counts are aggregated on the API server clock. For a team spread across timezones the bucket edges will follow the server's local hour.
- The app has no theme toggle; it is intentionally dark-only for the night-shift scene.
- The single-page bundle is around 500 kB because pages are not code-split yet. React Router route-level `lazy()` is the natural next step.
