# Packaging and installation

The workbench ships in one release with two compatible forms:

1. **Project workbench:** start OMP in the extracted folder. OMP reads `.omp/skills`, `.omp/agents`, `.omp/RULES.md` and `AGENTS.md`.
2. **OMP plugin:** build produces a folder with `package.json`, `skills/`, `agents/`, `rules/`, plus docs/templates/tools/config. Install it with `omp plugin link <folder>` or publish as a Git/npm/marketplace plugin.

## Build the bundle
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Build-ReWorkbenchBundle.ps1
```
Outputs:
- `dist/mini-red-<version>/` — working tree + plugin root files; no cases, dist, secrets, or git data.
- `dist/mini-red-<version>.zip` — installable archive with the same top-level folder.
- `dist/SHA256SUMS.txt`.

The release folder itself is the plugin root; there is no second divergent package tree.

The package script copies only explicit allowlisted paths and verifies that plugin skills/agents contain valid frontmatter and JSON configs. It does not execute target samples.

## Install locally
From a source clone, build the bundle first (or download and extract `mini-red-<version>.zip` from GitHub Releases):
```powershell
.\tools\Build-ReWorkbenchBundle.ps1
omp plugin link --local --dry-run .\dist\mini-red-2.11.0
omp plugin link --local .\dist\mini-red-2.11.0
```
`omp plugin link --local` creates a symlink; restart OMP or run `/reload keep`. Verify from the release directory with `omp render-system`; the workbench skills should appear. `omp plugin doctor` checks the global plugin installation, not a standalone folder. For a temporary isolated setup, use a separate OMP profile/agent directory and link the release there. Restart after plugin changes.

Because linking creates a live link to the extracted release, copy the release to a stable location first, or keep it at `C:\RE\re-workbench-release\`. Editing files in `dist` gets replaced by the next build.

## Publish
- Git / GitHub Releases: the `main` branch is the **project workbench** (skills under `.omp/skills`, agents under `.omp/agents` — start OMP in the cloned folder, or run `tools/Build-ReWorkbenchBundle.ps1` and `omp plugin link --local .\dist\mini-red-<version>`). GitHub Releases attach the prebuilt plugin archive `mini-red-<version>.zip` (and `SHA256SUMS.txt`); download and extract it to a stable folder, then run `omp plugin link --local <extracted>/mini-red-<version>`.
- Git (direct plugin install): `omp plugin install github:<owner>/<repo>#<tag>` requires a ref whose root has `package.json` and root `skills/`/`agents/` (for example a dedicated `plugin` branch that holds the built release tree). Do not put root `skills/` copies on `main` alongside `.omp/skills`—that would duplicate skill discovery in source checkouts.
- Marketplace: include `.omp-plugin/marketplace.json` with a plugin source pointing at the plugin folder. Pin Git sources by full SHA for reproducible installs.
- Npm: package the plugin root only; exclude `cases/`, traces, key material and internal paths.

## Configuration stays explicit
The plugin does **not** auto-register an MCP server. A single `.mcp.json` in the plugin would put either REA or x64dbg in every session and collapse the static/dynamic split. Choose one of:
- project: `.omp/mcp.json` from `config/mcp.rea.example.json`;
- dynamic profile: profile `mcp.json` from `config/mcp.x64dbg.example.json`;
- official Hex-Rays provider: `config/ida-hexrays.example.json`.

## Optional: global MCP servers and machine-local rules
By default, MCP servers and `.omp/config.yml` model/task settings only apply to sessions launched inside the project folder (`.omp/mcp.json`, `.omp/config.yml`). Plugin `skills/`, `agents/`, and `rules/` load globally from any directory once linked.

To make selected MCP servers and absolute script paths available in **every** OMP session regardless of cwd, without hardcoding machine paths into shared plugin rules:
1. Write `~/.omp/agent/mcp.json` (`C:\Users\<you>\.omp\agent\mcp.json` on Windows) using the `mcpServers` entries from `.omp/mcp.json` and/or `config/*.example.json` with **absolute** `command`/`args` paths. Set `"instructions": false` to keep server instructions out of system prompts, and `"enabled": false` on live-GUI bridges (e.g. an SSE proxy to x64dbg) that exit when the debugger is not running—enable them on demand with `/mcp enable <name>`.
2. For `case-memory` in a global file, set `"env": { "RE_CASE_ROOT": "<absolute path to workbench>/cases" }` so case databases resolve to the canonical case tree regardless of cwd.
3. Put machine-specific absolute `tools/`, `docs/`, and `cases/` paths in a user rule at `~/.omp/agent/rules/re-workbench-local-paths.md` with `description` frontmatter and **without** `alwaysApply: true`. Omitting `alwaysApply` places it in OMP's Rulebook bucket: only its one-line `name + description` appears in unrelated sessions' system prompts, and full content is read on demand via `rule://re-workbench-local-paths`. Keep case-specific names and target details out of global rules entirely.
4. Verify from an external directory without an LLM call: run `omp render-system -p` and `omp --mode rpc` followed by a `/mcp list` and `/mcp test <name>` prompt (local slash commands complete with `agentInvoked: false`).
Never commit API keys, debugger tokens, sample manifests, or case captures. Template configs use paths; secrets stay in environment variables. The release includes `config/*.example.json` and `config/ida-headless.json`; the latter uses a `C:/path/to/re-workbench/cases/.scratch` placeholder. Update paths after moving the release. `third_party/` and `research/` remain inside the source project but are intentionally not copied into the release archive.

## Versioning
`VERSION` holds the source version. Update it when plugins/skills/agents change. Keep schema/tool versions in each case manifest. This project is released under the MIT License; see `LICENSE` (shipped inside every release bundle).
