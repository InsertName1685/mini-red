# Reverse-engineering knowledge index

`entries.jsonl` is a curated discovery catalog for methods and references that are easy to miss in general LLM knowledge. It is not a claim that every technique works on every Windows build or target. Each entry has a practical use, search terms, caveats, a next probe, and primary sources.

## Search

From the workbench root:

```powershell
python tools/ReKnowledge.py search --query "NtQueryInformationProcess debug"
python tools/ReKnowledge.py search --query "devirtualization VM handler"
python tools/ReKnowledge.py search --query "DPAPI license token"
python tools/ReKnowledge.py search --query "MinHook trampoline"
python tools/ReKnowledge.py search --query "IRQL callback"
```

The first search builds `index.sqlite` from the JSONL source. The index is generated locally and excluded from source control. Search returns compact cards; use `get --id <id>` for the full entry and its sources.

## Research order

1. Search this catalog before asking Firecrawl for a known technique.
2. Read the linked primary source and check its version/build applicability.
3. Use the entry's `probe` to choose a local static or runtime observation.
4. If the catalog has no suitable entry or the source is stale, use Firecrawl and add a reviewed entry.

Catalog entries are discovery aids, not target evidence and not proof that a technique is present. Do not infer a protection mechanism from a keyword alone.

## Entry schema

- `id`: stable kebab-case identifier.
- `category`: `ntapi`, `pe`, `obfuscation`, `anti-analysis`, `injection`, `kernel`, `auth`, `game`, `dynamic`, or `workflow`.
- `title`, `summary`, `when_to_use`: compact discovery text.
- `keywords`: alternate terms, API names, tools, and method names.
- `caveats`: version, fidelity, coverage, or interpretation limits.
- `probe`: the cheapest useful next observation.
- `sources`: primary documentation, source, paper, or tool references.
- `evidence`: `official`, `source`, `paper`, or `community`.
- `confidence`: confidence in the catalog description, not in a target conclusion.
- `last_reviewed`: review date, not a guarantee of current behavior.

## Validation

```powershell
python tools/ReKnowledge.py check
python tools/ReKnowledge.py stats
python tools/Test-ReKnowledge.py
```

The test checks schema/duplicate IDs, expected searches, fallback behavior, full-entry retrieval, and deterministic index rebuilding.

## Expanding the catalog (parallel agent batches)

Agents expanding the catalog should write to a **disjoint batch file** (never directly append to `entries.jsonl` concurrently), verify every source URL returns HTTP 200, and keep entries concise (~120–180 words total text per entry so fetched cards stay token-cheap). Then validate and merge:

```powershell
python tools/Merge-ReKnowledge.py path/to/batch.jsonl            # dry-run validation
python tools/Merge-ReKnowledge.py --apply path/to/batch.jsonl    # merge and rebuild index
python tools/Test-ReKnowledge.py
```

Move merged batch JSONL files out of `knowledge/` afterwards (the release build strips `expansion-*.jsonl`, `*.log`, and `*.pid` automatically).
