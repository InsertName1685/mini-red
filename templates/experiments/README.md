# Runtime experiment card

Experiment ID:
Operator (one only):
Artifact SHA-256 and original path:
VM/checkpoint and isolation:
Authorized scope:

## Hypothesis
What exact static claim needs runtime evidence?

## Input and observation
- command line / attach target / controlled input:
- module, RVA, breakpoint, or API observation:
- expected signal:
- failure signal:
- maximum events / instructions / duration / trace bytes:
- stop condition:

## Predicted limitations
Timing alteration, unobserved threads, anti-analysis behavior, inaccessible code, secrets/personal data in captures, and coverage not established:

## Mutation approval
Read-only by default. List every allowed register, memory, patch, file, or configuration mutation:

## Cleanup and disposition
Breakpoints/hooks to remove, process owner, detach/terminate policy, files to preserve, process and network state to verify:

## Result
- actual target digest:
- trace/capture digest:
- observed events with indices and module+RVA:
- negative results and exact coverage:
- termination/detachment verified:
- supported/contradicted/unresolved:
