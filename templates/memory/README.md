# Durable case memory

`case.db` is the canonical append-only evidence/coordination store for this case. It uses SQLite WAL and requires no network or model service.

## Resume

```powershell
python ../../tools/re_memory.py --case . status
python ../../tools/re_memory.py --case . resume
```

From the workbench root, use `python tools/re_memory.py --case cases/<case> ...`.

## Store a finding

```powershell
python ../../tools/re_memory.py --case . append `
  --kind finding --actor static-scout-1 `
  --text "Observed module.dll!0x14001230 dispatch the checker." `
  --evidence "ev_..." --confidence 0.9
```

Use `observation`, `finding`, `unknown`, `decision`, `experiment`, `handoff`, or another lowercase event kind. Append a superseding event to correct a claim; do not rewrite old events.

## Coordinate

- Write a handoff before another agent resumes the work.
- Pin exact event IDs with `--ref`.
- Acquire `idb:<artifact-hash>`, `vm:<vm-name>`, or `build:<path>` before exclusive use.
- Release leases in `finally`; expired leases can be reclaimed explicitly.
- Checkpoint after each phase and before compaction or risky runtime changes.

The MCP server exposes the same operations as `case_*` tools. Large traces, dumps, source snapshots, and binaries remain files; the database stores their hashes and references.
