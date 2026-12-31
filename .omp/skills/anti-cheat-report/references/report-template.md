# Anti-cheat research report: <product/build>

Artifact SHA-256:
Report date:
Analyst / model / tool revisions:
Status: draft / reviewed / final

## 1. Executive summary
- Question and decision this report supports:
- Top three findings, each with evidence ID:
- What was verified, what is inferred, what remains unknown:

## 2. Target and test baseline
| Artifact | Role | SHA-256 | Version/build | Notes |
|---|---|---|---|---|
| | | | | |

VM image/build, OS update level, architecture, Secure Boot/VBS/HVCI, test signing, debugger/verifier state, network profile, snapshot name, clock/time zone.
Baseline command line, controlled input, process tree, sample exceptions. Never mix builds without a build column.

## 3. Architecture
- Launcher, services, user processes, DLLs, drivers, configs, updaters.
- Startup/initialization and shutdown paths with module+RVA and evidence.
- Diagram or component relationship map (include only supported relationships).

## 4. Trust boundaries and interfaces
| Boundary | Caller | Receiver / privilege | Input or IPC | Validation | Evidence |
|---|---|---|---|---|---|
| User → service | | | | | |
| User → driver IOCTL | | | | | |
| Driver → kernel API | | | | | |
| Client → telemetry | | | | | |

Include device names, symlinks, descriptors, RPC/ALPC/named pipes, shared memory, IOCTL codes, file formats, protocol versions, authentication and token checks. Mark static-only interfaces as unobserved at runtime.

## 5. Protocol and telemetry map
| Message/event | Trigger | Fields/purpose | Transport | Capture index | Notes |
|---|---|---|---|---|---|
| | | | | | |

Include DNS/TLS endpoints, retries, heartbeat, batching, compression/encryption, sequence numbers, update/config fetch, failure handling. Captured payloads may contain secrets; reference files, do not paste tokens.

## 6. Detection and protection matrix
| ID | Mechanism | Location (module!RVA) | Trigger/preconditions | Input | Output/report path | Evidence | Kind | Confidence |
|---|---|---|---|---|---|---|---|---|
| D-001 | | | | | | | observed static/runtime | |

Group by debugger/process, timing/CPU/VM, memory/module integrity, handles/objects, kernel callbacks, filesystem/network, server-side/telemetry. Record cross-channel dependencies and negative coverage.

## 7. Bypass and interoperability experiments
| ID | Target check(s) | Technique (env/config/hook/patch/driver) | Baseline | Change | Result | Side effects | Reproducible? | Evidence |
|---|---|---|---|---|---|---|---|---|
| B-001 | | | | | | | | |

For every code change provide patch manifest path, original bytes/VA/RVA and restored state. Distinguish:
- check not observed;
- check observed and ignored;
- check passed under instrumentation but flagged in telemetry;
- check passed locally, server result unknown;
- check passed on this build only.

Include timing, module-load, memory-layout, file/registry, network and cross-check side effects. Do not use "undetected" without defining the tested channel/build/window.

## 8. Kernel/driver assessment
List driver names, hashes, signing, load reason, device interfaces and callbacks. For each driver:
- input validation, length/overflow, user pointer capture, IRQL and pool types;
- IRP lifetime, cancellation, concurrency, cleanup, unload and PnP/power paths;
- IOCTL authorization and privilege changes;
- artifacts/config/update persistence;
- verifier/WinDbg/CodeQL test status and untested branches.

## 9. Security and stability findings
| ID | Severity | Finding | Affected component/version | Evidence | Impact | Recommendation | Status |
|---|---|---|---|---|---|---|---|
| F-001 | | | | | | | |

Use a stated severity method (for example CVSS 4.0 where applicable). Separate anti-cheat mechanisms from security defects; a scanner or TLS pin is not automatically a vulnerability.

## 10. Privacy and data collection
Data collected in baseline, where stored/sent, retention/update/crash behavior, identifiers, potential sensitive contents. Evidence/capture indices.

## 11. Coverage and unresolved questions
| Question | Status answered/partial/unresolved | Evidence | Search/trace boundary | Next falsifier |
|---|---|---|---|---|
| | | | | |

Include failed experiments, missing symbols, unexercised paths, untested OS/GPU/hardware, uninstrumented threads, trace drops, and differences between local and online behavior.

## 12. Reproduction appendix
- Commands and scripts with hashes; baseline/experiment pairings; patch restore steps.
- Symbols mapping and image bases; trace/log/capture file names; Evidence IDs.
- Environment cleanup/restore state.
