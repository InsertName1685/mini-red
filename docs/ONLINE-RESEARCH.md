# Online research and knowledge-gap coverage

Reverse-engineering agents need current external facts as well as binary evidence. This workflow adds a bounded research loop for APIs, file formats, engines, packers, hypervisors, debugger transports, driver models, tool errors, and version-specific behavior.

## Research is a separate evidence class

| Evidence | What it can establish |
|---|---|
| Target bytes / IDA / REA | What this artifact contains and how its code is structured |
| Runtime trace / guest observation | What this build did under a declared configuration |
| Official docs / source / release | What an API, format, tool, or version is contracted to do |
| Paper / standard | Published algorithm, model, measurement, or specification |
| Blog / forum / model prior | Leads and hypotheses, not final proof |

Do not use a web page to claim that a particular target executed a behavior. Do not use a target observation to claim that every version of an API behaves the same way.

## The gap queue

Add an entry whenever the agent encounters one of these:

- Unfamiliar API, structure, instruction, file format, engine, packer, or protection mechanism.
- A tool option or error whose meaning may have changed.
- A version-specific claim, missing symbol, contradictory decompilation, or uncertain debugger transport.
- A need for a known-good reference implementation, test fixture, algorithm, or benchmark.
- A missing hypervisor/guest/debugger capability.

Each entry has a decision, scope, version, queries, sources, local evidence, status, and next probe. Use `templates/research/README.md`.

```text
unknown
  → bounded research question
  → primary source search
  → scrape/read the exact contract
  → save source + version + hash
  → compare with local evidence
  → answered / partial / contradicted / unresolved
  → next local probe
```

## Firecrawl setup

### Option A — local MCP through OMP

`config/mcp.firecrawl.example.json` uses the official `firecrawl-mcp` stdio server pinned to the researched 3.47.0 baseline:

```json
{
  "mcpServers": {
    "firecrawl": {
      "command": "npx",
      "args": ["-y", "firecrawl-mcp@3.47.0"],
      "env": { "FIRECRAWL_API_KEY": "${FIRECRAWL_API_KEY:-}" }
    }
  }
}
```

Set `FIRECRAWL_API_KEY` in the environment for the full authenticated surface. Local keyless startup has a reduced surface. Review newer releases before changing the pin.

### Option B — hosted keyless MCP

`config/mcp.firecrawl-hosted.example.json` connects to:

```text
https://mcp.firecrawl.dev/v2/mcp
```

The current hosted keyless tier exposes `firecrawl_search`, `firecrawl_scrape`, and `firecrawl_parse`, rate-limited. Use OAuth or an API key for the larger tool surface. For an authenticated remote connection, configure the Authorization header through OMP secret substitution:

```json
"headers": { "Authorization": "Bearer ${FIRECRAWL_API_KEY}" }
```

Do not put the key in the URL, a committed file, or a chat message.

### Option C — Firecrawl Local/self-hosted

The downloaded Firecrawl repository documents three deployment modes:

- **Firecrawl Local:** local scrape/crawl/map, local browser/PDF/Office handling, and an MCP server. Search and Alexandria use Cloud; set `FIRECRAWL_CLOUD=off` to disable Cloud fallback.
- **Firecrawl Cloud:** hosted search, scrape, interact, agent, and Alexandria.
- **Self-hosted server:** Docker Compose with Redis, PostgreSQL, and browser services.

Use Local when page fetching must stay on your machine. Register `firecrawl-local mcp` as a stdio server; `config/mcp.firecrawl-local.example.json` uses `--public-only` to refuse localhost/private targets. Set `FIRECRAWL_CLOUD=off` when no Cloud fallback is wanted. Use Cloud when search scale, browser interaction, or Alexandria is more important. The self-hosted server does not include Alexandria.

Sources: [Firecrawl repository](https://github.com/firecrawl/firecrawl), [Firecrawl MCP server](https://github.com/firecrawl/firecrawl-mcp-server), [MCP tool availability](https://docs.firecrawl.dev/mcp-server/tools), [Local MCP setup](https://docs.firecrawl.dev/mcp-server/local).

## Choosing the research tool

| Question | First tool | Follow-through |
|---|---|---|
| “What does this API/tool option mean?” | `firecrawl_developer_search` / `firecrawl developer` | Read official docs/README and exact version |
| “Did this bug get fixed?” | Developer Index issues/PRs | Confirm the merge is in a released tag/changelog |
| “What tools exist for X?” | `firecrawl_search` | Scrape the project’s own repository, not only a directory listing |
| “What does this paper actually measure?” | `firecrawl_research_*` | Read the paper body for the specific constraint |
| “What pages document this format?” | `firecrawl_map` | Scrape only relevant pages; bounded crawl if needed |
| “What is in this PDF/spec?” | `firecrawl_scrape` / `firecrawl_parse` | Save the source and cite page/section |

The current Firecrawl MCP documentation says `firecrawl_agent` and `firecrawl_agent_status` were removed in 3.47.0. Use search plus scrape rather than building a dependency on those names.

## Capture evidence with the wrapper

Initialize a case first, then run:

```powershell
# Search the web and save the result plus a SHA-256 manifest
.\tools\Invoke-ReResearch.ps1 `
  -CaseName "sample-001" `
  -Mode search `
  -Query "Microsoft WinDbg MCP KDNET remote debugging" `
  -Limit 5

# Scrape one primary page
.\tools\Invoke-ReResearch.ps1 `
  -CaseName "sample-001" `
  -Mode scrape `
  -Url "https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/windbg-mcp-overview"

# Search developer documentation/issues
.\tools\Invoke-ReResearch.ps1 `
  -CaseName "sample-001" `
  -Mode developer `
  -Query "Hyper-V MCP guest execution WinDbg debugging"

# Search the paper index
.\tools\Invoke-ReResearch.ps1 `
  -CaseName "sample-001" `
  -Mode research `
  -Query "binary devirtualization virtual machine obfuscation"
```

Outputs:

```text
cases/<case>/research/<timestamp-id>.md   # raw result
cases/<case>/research/<timestamp-id>.json # query, URL, time, exit code, SHA-256
```

The wrapper launches only the Firecrawl CLI. It does not execute a target or send artifact bytes. Queries still can contain sensitive information, so use generic API/error terms.

Verify a local Firecrawl MCP server directly, without relying on UI discovery:

```powershell
python .\tools\Test-ReMcp.py `
  --require firecrawl_search `
  --require firecrawl_scrape `
  -- npx.cmd -y firecrawl-mcp@3.47.0
```

## Research-to-analysis handoff

A research scout returns:

1. Answered questions.
2. Source-backed facts with URLs and versions.
3. Contradictions and source limitations.
4. Remaining gaps.
5. The next local probe.

The coordinator then decides whether to:

- update an API/type/format model;
- change the next static query;
- write a small oracle or parser;
- select a VM/debugger transport;
- record an unresolved limitation instead of guessing.

Keep raw pages out of the main context. Store the snapshot, extract the relevant passage, and cite both the URL and snapshot hash.

## Freshness and contradiction rules

- Pin tool versions in the case manifest; “latest” is not a reproducible research result.
- A merged PR is not necessarily in the installed release.
- A directory/aggregator listing is a discovery lead; the project README/source/release is the capability evidence.
- If two primary sources disagree, record both and identify the version/configuration that explains the difference.
- If research cannot answer the gap, mark it unresolved and choose a local experiment; do not fill the gap with a fluent summary.

## Research profile boundaries

Use a research-enabled OMP profile or enable Firecrawl only for research sessions. Keep the static binary profile limited to REA/IDA and the dynamic profile limited to the selected VM/debugger servers. This avoids unnecessary tool schemas, accidental web actions, and mixing external instructions with target evidence.
