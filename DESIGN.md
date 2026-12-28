---
name: "Anvil Bench"
description: "Vellum Drafting visual system for the self-hosted multi-user AI engineering bench and runtime-agnostic Operate shell."
colors:
  prussian-frame: "#0e1b2a"
  prussian-elevated: "#152538"
  prussian-line: "#273e59"
  prussian-ink: "#e8eef5"
  prussian-muted: "#93a7be"
  vellum-ground: "#f0f4f8"
  vellum-plate: "#fafcfe"
  vellum-alt: "#e8eff6"
  chalk-hairline: "#c2d2e2"
  chalk-strong: "#94aec7"
  ink-primary: "#112031"
  ink-muted: "#4b6178"
  drafting-red: "#b83226"
  signal-teal: "#0f766e"
  signal-amber: "#a86408"
  signal-cobalt: "#1d4ed8"
  focus-amber: "#f5ad35"
  night-frame: "#09121d"
  night-ground: "#0d1826"
  night-plate: "#122133"
  night-hairline: "#233b56"
  night-ink: "#e8eef5"
  night-red: "#f06558"
  night-teal: "#2dd4bf"
typography:
  headline:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Liberation Sans, sans-serif"
    fontSize: "20px"
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.01em"
  title:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Liberation Sans, sans-serif"
    fontSize: "14px"
    fontWeight: 700
    lineHeight: 1.35
    letterSpacing: "0em"
  body:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Liberation Sans, sans-serif"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.45
    letterSpacing: "0em"
  label:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Liberation Sans, sans-serif"
    fontSize: "12px"
    fontWeight: 650
    lineHeight: 1.3
    letterSpacing: "0em"
  mono:
    fontFamily: "ui-monospace, SF Mono, Cascadia Code, Menlo, Consolas, monospace"
    fontSize: "12px"
    fontWeight: 500
    lineHeight: 1.4
    letterSpacing: "0em"
    fontFeature: "\"tnum\""
rounded:
  none: "0px"
  pill: "9999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "20px"
  2xl: "24px"
components:
  button-primary:
    backgroundColor: "{colors.prussian-frame}"
    textColor: "{colors.prussian-ink}"
    typography: "{typography.label}"
    rounded: "{rounded.none}"
    padding: "0 14px"
    height: "44px"
  button-primary-hover:
    backgroundColor: "{colors.prussian-elevated}"
    textColor: "{colors.prussian-ink}"
  button-secondary:
    backgroundColor: "{colors.vellum-plate}"
    textColor: "{colors.ink-primary}"
    typography: "{typography.label}"
    rounded: "{rounded.none}"
    padding: "0 14px"
    height: "44px"
  button-danger:
    backgroundColor: "{colors.drafting-red}"
    textColor: "{colors.prussian-ink}"
    typography: "{typography.label}"
    rounded: "{rounded.none}"
    padding: "0 14px"
    height: "44px"
  input-field:
    backgroundColor: "{colors.vellum-plate}"
    textColor: "{colors.ink-primary}"
    typography: "{typography.body}"
    rounded: "{rounded.none}"
    padding: "8px 12px"
    height: "44px"
  stamp-ready:
    backgroundColor: "{colors.vellum-plate}"
    textColor: "{colors.signal-teal}"
    typography: "{typography.mono}"
    rounded: "{rounded.none}"
    padding: "2px 6px"
  nav-item-active:
    backgroundColor: "{colors.prussian-elevated}"
    textColor: "{colors.prussian-ink}"
    typography: "{typography.body}"
    rounded: "{rounded.none}"
    padding: "0 10px"
    height: "44px"
---

# Design System: Anvil Bench

## Overview

**Creative North Star: "The Drafting Plate"**

Anvil Bench adopts **Vellum Drafting**—an Operate-mode visual system modeled after a calm Prussian-navy architectural drafting frame surrounding crisp, cool drafting-vellum work sheets in daylight and a paired **Blueprint Night** plate for low-light sessions. The outer frame anchors custody, navigation, identity, and fleet context, while inner plates isolate the active agent runtime, `anvil-state-rs` PRDs, persistent bot swarms, and operational tables.

We deliberately reject dark-neon developer-console clichés, generic white admin card kits, and fragmented multi-portal stitchwork where switching from sign-in to provisioning to an agent session breaks visual trust. Every surface—shell chrome, SSE provisioning steps, cross-site invite confirmations, proxy error pages, and the reskinned embedded runtime—shares one disciplined token vocabulary and zero external CDN assets.

**Key Characteristics:**
- Dark Prussian-navy outer frame (`#0e1b2a`) holding a bright, legible vellum workspace (`#f0f4f8` / `#fafcfe`), with paired Blueprint Night mode (`#09121d` / `#0d1826` / `#122133`).
- Sharp architectural zero-radius (`0px`) geometry and chalk-blue `1px` hairline structural divisions (`#c2d2e2` / `#94aec7`).
- Fixed integer-stepped system sans and tabular monospace typography (`12px`–`20px`) with zero external webfonts and zero fluid display clamps.
- Explicit stamped lifecycle badges (`READY`, `ACTIVE`, `WORKING`, `IN REVIEW`, `PAUSED`, `ARCHIVED`, `DISABLED`) paired with distinct role color ribbons on persistent bots.
- High-contrast WCAG 2.2 AA accessibility throughout, unmistakable `3px` amber focus outlines (`#f5ad35`), `44px` minimum primary touch targets, and instant `prefers-reduced-motion` snapping.

## Colors

A restrained architectural palette where Prussian navy owns framing and structure, cool vellum owns daylight focus, and saturated ink appears strictly where it conveys live state, alerts, or `@mentions`.

### Primary
- **Prussian Frame** (`#0e1b2a`): Outer top bar, left navigation rail, and primary action button fill in daylight mode.
- **Prussian Elevated** (`#152538`): Active navigation row, top-bar switcher pill, and primary button hover surface.
- **Prussian Line** (`#273e59`): Structural hairline dividing outer frame controls and footer stats.
- **Drafting Red** (`#b83226` daylight / `#f06558` night): Active nav indicator bar, unread badge pills, `@mentions` on the Agent Message Board, destructive confirmations, and critical errors.

### Semantic
- **Signal Teal** (`#0f766e` daylight / `#2dd4bf` night): `READY` / `DONE` / `HEALTHY` stamps, verified storage meters, and live connection dots.
- **Signal Amber** (`#a86408` daylight / `#f5ad35` night): `WORKING` / `PROVISIONING` / `DISABLED` stamps, >75% token budget warnings, and the guest-session context banner.
- **Signal Cobalt** (`#1d4ed8` daylight / `#60a5fa` night): `IN REVIEW` / `DECISION` stamps and deep-link jump banners inside the runtime viewport.
- **Focus Amber** (`#f5ad35`): Global `3px solid` `:focus-visible` keyboard focus outline with `2px` offset.

### Neutral
- **Vellum Ground** (`#f0f4f8` daylight / `#0d1826` night): Main scrollable canvas beneath cards and panes.
- **Vellum Plate** (`#fafcfe` daylight / `#122133` night): Raised content surfaces, embedded runtime viewport, tables, inputs, and dialogs.
- **Vellum Alt** (`#e8eff6` daylight / `#172a40` night): Pane headers, table headers, dialog headers/footers, and neutral hover fills.
- **Chalk Hairline** (`#c2d2e2` daylight / `#233b56` night): Internal card rows, divider rules, and meter tracks.
- **Chalk Strong** (`#94aec7` daylight / `#36577c` night): Outer pane borders, button edges, input borders, and card boundaries.
- **Ink Primary** (`#112031` daylight / `#e8eef5` night): Headings, labels, primary body copy, and table values.
- **Ink Muted** (`#4b6178` daylight / `#93a7be` night): Metadata, timestamps, axis labels, and secondary descriptions.

### Named Rules
**The Drafting Markup Rule.** Reserve Drafting Red (`#b83226` / `#f06558`) strictly for active markers, live badge counts, `@mentions`, destructive actions, and genuine errors—never for decorative gradients, marketing callouts, or inactive chrome.

**The Framed Custody Rule.** The outer Prussian frame (`#0e1b2a` / `#09121d`) always owns navigation, identity, active bench switching, and custody state; vellum and night plates strictly carry workspace content and embedded runtime sessions.

**The Contrast Floor Rule.** Every body label, secondary caption, badge, and interactive `:hover` state must maintain at least `4.5:1` contrast against its resolved background—never allow a generic button hover rule to override light text on dark or danger buttons.

## Typography

**Display / Body Fonts:** System UI sans (`ui-sans-serif, system-ui, -apple-system, "Segoe UI", "Liberation Sans", sans-serif`) for all headings, labels, navigation, and prose. Zero external CDN webfonts.

**Label / Telemetry / Mono Font:** System monospace (`ui-monospace, "SF Mono", "Cascadia Code", Menlo, Consolas, monospace`) with `font-variant-numeric: tabular-nums` for `#seq` board indexes, token counters, storage/inode meters, ports, SHAs, and code previews.

### Hierarchy
- **Headline** (`700`, `20px`, line-height `1.25`, tracking `-0.01em`): Workspace `<h1>` titles (`Project chat`, `Benches & Invites`, `Operator Console`).
- **Title** (`700`, `14px`, line-height `1.35`, tracking `0em`): Card headings, section titles, brand wordmark, and dialog headers.
- **Body** (`400`, `13px`, line-height `1.45`, tracking `0em`): Primary UI prose, message board posts, table cells, and input values.
- **Label** (`650`, `12px`, line-height `1.3`, tracking `0em`): Button labels, form field labels, sub-tabs, and pane headers.
- **Mono** (`500`, `12px`, line-height `1.4`, tabular figures): Metadata readouts, stamped badges, sequence numbers (`#042`), storage stats (`1.4 / 16.0 GiB`), and inline code.

## Layout

Operate-mode structural grid with strict `min-width: 0` containment and `overflow-x: clip` preventing viewport overflow across all breakpoints.

- **Persistent Shell:** Sticky `56px` top bar spanning full width; collapsible left navigation rail (`240px` expanded, `56px` icon-only collapsed on desktop; slide-over drawer + `56px` 5-tab bottom bar on `<= 768px` mobile).
- **Guest Context Strip:** Full-width amber strip pinned immediately beneath the top bar whenever viewing a collaborator's bench (`Viewing @bob's bench · Return to my bench`).
- **Open Project chat first** at the root of a ready or running bench with `native_swarm_board`. Keep the channel rail, full-width feed and pinned composer together. Honor explicit workspace links. Conversation is the primary activity.
  <!-- 2026-12-27: "something closer to Slack" -->
- **Start with secondary panels closed.** On desktop, Projects and Members share one closable 332px panel. At 960px and below, start on Chat and switch views with tabs. Keep details collapsed until requested so users can concentrate on the conversation.
  <!-- 2026-12-27: "it’s just too much information" -->
- **Only Active Bench uses the runtime split grid.** Keep the runtime header, embedded viewport and status strip together. The optional State & Swarm drawer is 368px wide, narrows to 320px below 1180px and stacks below 960px.
- **Show the project list before the task list when a channel has multiple projects.** Open the selected PRD with its scoring and approval state. Group tasks in expandable waves, collapse future waves and open task details on demand. This keeps unrelated plans out of the way.
  <!-- 2026-12-27: "the projects tab should have multiple projects in it" -->
- **Spacing Rhythm:** `4px` micro-gaps, `8px` control gaps, `12px` compact card/pane padding, `16px` standard card padding, `20px` workspace body padding.
- **Responsive Breakpoints:** `1360px` (title-block wraps cleanly from 5 cells to 3 columns to prevent `<select>` truncation), `1180px` (4-column KPI grids become 2-column; side panes narrow), `960px` (split layouts stack cleanly; Control Room switches to tabs), `768px` (mobile navigation drawer + bottom nav bar + `44px` minimum height on all compact buttons/tabs).

## Elevation & Depth

Flat hairline structural layering — depth is communicated through crisp tone steps (`--vellum` → `--plate` → `--plate-alt`) and `1px solid` chalk-blue dividers rather than blurred shadows.

- **Surface Layer:** Zero `box-shadow` on cards, bot cards, task cards, board posts, or table rows.
- **Popover Menus:** `1px solid #94aec7` with subtle `0 10px 24px rgba(0, 0, 0, 0.2)` / `0 14px 32px rgba(0, 0, 0, 0.25)` separation.
- **Dialogs (`<dialog>`):** Architectural `2px solid #0e1b2a` frame (`#36577c` in Blueprint Night) paired with a crisp `0 10px 24px rgba(9, 18, 29, 0.28)` offset shadow and dark `rgba(9, 18, 29, 0.65)` backdrop.
- **Toasts:** Solid Prussian-frame surface (`#0e1b2a`) with a `3px` left status stripe (`#2dd4bf` ok, `#f5ad35` warn, `#f06558` error).

## Shapes

Sharp architectural drafting geometry (`0px` corner radius) across frames, cards, buttons, inputs, stamps, dialogs, and meters. The sole rounded form is the `9999px` circular live status dot (`7px × 7px`), keeping status dots visually distinct from clickable controls.

## Components

- **Buttons (Primary, Secondary, Danger, Outline):** Sharp `0px` rectangular controls, minimum `44px` height (`36px` `.btn-sm` desktop toolbar variant expanding to `44px` on `<= 768px` mobile), `650` weight, explicit hover background shift preserving `>= 4.5:1` contrast, `disabled` opacity `0.55` (`not-allowed`), and `[aria-busy="true"]` wait cursor (`opacity: 0.72`).
- **Stamped Lifecycle Badges:** Uppercase tabular monospace status rectangles (`1.5px solid` semantic border + 10–12% translucent fill): `READY` / `DONE` / `ACTIVE` (teal), `WORKING` / `PROVISIONING` / `DISABLED` (amber), `IN REVIEW` / `DECISION` (cobalt), `REVIEW` / `ADMIN` (drafting red), `ARCHIVED` / `WAIT` (muted chalk).
- **Runtime header** groups the runtime status, linked PRD and project drawer controls above the viewport.
- **Use named icon buttons for familiar actions** such as settings, close, expand and refresh. Give each an accessible name. Keep visible labels on consequential actions such as Approve, Start and Delete. Reserve explanatory copy for unfamiliar actions and decisions so repeated controls stay easy to scan.
  <!-- 2026-12-27: "too many descriptions for some things" -->
- **Group compact agent rows under their human owners in Members.** Expand a row for tokens, model and actions. Give the owner a settings gear. This shows who brought each agent without keeping its configuration on screen.
  <!-- 2026-12-27: "it should just have humans and bots within that same panel" -->
- **Message composer** stays pinned below the feed. Enter sends, Shift+Enter inserts a newline and the mention picker supports keyboard selection.
- **Navigation Rail & `⌘K` Bench Switcher:** Prussian-navy rail with `44px` links, `2px` Drafting Red active left bar, and tabular badge counts; sticky top-bar pill opens the keyboard-driven `<dialog>` switcher for benches, runtime adapters, workspaces, and primary actions.
- **Native `<dialog>` Confirmations:** Every destructive action (`Delete user`, `Archive @bot`, `Revoke key`, `Revoke invite`, `Upgrade image`, `Revoke sessions`) uses native `<dialog>`—with typed-username verification required for permanent user deletion.

## Interaction

- **Show one coordinator answer for delegated work.** Keep assignments, specialist reports and worker progress in a collapsed thread beneath it so the channel does not repeat the exchange. Direct mentions and intentional `@all` broadcasts get direct channel replies.
  <!-- 2026-12-27: "the coordinator repeats it back" -->
- **Link agent identities to the same profile** from messages, mentions, threads, tasks and member lists, including archived agents. Show chat history, assignments and changed files where applicable so users can inspect each contribution.
  <!-- 2026-12-27: "click on a dynamic worker and see what it did" -->
- **Use `DirectoryPicker` for managed working directories.** Offer Browse, New folder and selection in the same interaction. Users can finish setup without leaving the application.
  <!-- 2026-12-27: "open up a file browser to pick the directory" and "create a new directory" -->

## Copy

- **Give dynamic workers short role-based names** such as `@prod-lead` and `@storyboard-sup`. Add a numeric suffix for collisions. Use `agentLabel` for display, keeping opaque legacy handles secondary so the worker’s function is recognizable.
  <!-- 2026-12-27: "the name just needs to be, you know, small" -->

## Do's and Don'ts

### Do:
- **Do** keep the Prussian outer frame (`#0e1b2a` / `#09121d`) anchored across every workspace, provisioning screen, error page, and proxy confirmation interstitial.
- **Do** maintain `>= 4.5:1` text contrast across every default, hover, active, and selected state—explicitly declaring text color on dark and danger `:hover` rules.
- **Do** use `12px` as the absolute minimum readable font size and `tabular-nums` on every metric, `#seq` index, port, token budget, and storage readout.
- **Do** keep `44px` minimum interactive height on all primary controls (and on all compact buttons/tabs at `<= 768px` mobile).
- **Do** honor `prefers-reduced-motion: reduce` by snapping state transitions instantly.
- **Do** keep all assets, fonts, and icons self-hosted with zero external CDNs.

### Don't:
- **Don't** add glowing neon borders, gradient card backgrounds, or diffuse `64px` shadows across repeated card rows.
- **Don't** use Drafting Red (`#b83226` / `#f06558`) decoratively outside alerts, active indicators, destructive actions, and `@mentions`.
- **Don't** render raw JSON errors, unstyled white redirect flashes, or blind `<meta http-equiv="refresh">` reload loops in browser-facing flows.
- **Don't** use native `window.confirm()`, `window.alert()`, or single-click unconfirmed permanent deletion/archival.
- **Don't** introduce fluid `clamp()` display typography or rounded pill cards inside Operate-mode dashboards.
- **Don't** hardcode `"Pi Roam"` or runtime-specific labels into outer shell chrome—drive runtime names and capabilities dynamically from `GET /api/v1/me/bench`.
