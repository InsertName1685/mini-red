---
name: re-knowledge
description: Search the curated reverse engineering knowledge catalog for niche Windows internals, obfuscation, injection, kernel, authentication, and tool methods before broad online research.
---

# Reverse engineering knowledge

Use the catalog to discover a method, source, or distinction you did not know to search for. It is a discovery index, not a substitute for target evidence or primary documentation.

## Search first

```bash
python tools/ReKnowledge.py search --query "ProcessDebugPort anti debug"
python tools/ReKnowledge.py search --query "virtualization devirtualization symbolic execution"
python tools/ReKnowledge.py list --category kernel
python tools/ReKnowledge.py get --id process-debug-port
```

Search returns compact IDs, titles, categories, keywords, and source URLs. Use `show` for the selected entry's practical use, caveats, and probe. Do not print the entire catalog into the conversation.

## Evidence boundary

- A catalog entry is a research lead, not proof that a target uses the method.
- Follow the primary source for exact structures, version-specific behavior, and implementation details.
- Record the source URL and accessed date in the case research ledger.
- Reconcile the method with local bytes, disassembly, traces, or a controlled experiment.
- Add a new entry only when it has a practical use, a primary source, and a meaningful caveat or distinction.

## Coverage

The catalog covers NTAPI/phnt, PE loader internals, obfuscation/devirtualization, anti-analysis, injection/hooking, kernel drivers, authentication/licensing, memory forensics, game engines, and evidence/provenance. It intentionally favors non-obvious distinctions over generic definitions.
