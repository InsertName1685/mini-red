# Driver build and test matrix

Use only on the designated test VM or build host. Record OS build, architecture, WDK/VS versions, Secure Boot, HVCI/VBS, test signing, verifier state, and snapshot.

## Build gates
- [ ] MSVC x64 warnings as errors; WDK project imports the intended Windows target version.
- [ ] `/analyze` driver code analysis with no new warnings in changed files.
- [ ] Microsoft Windows Driver CodeQL suites run against the driver source; retain SARIF/log.
- [ ] INF validation and `InfVerif` when an INF is shipped.
- [ ] Unit tests for every parsing/range/queue helper on the host.

## VM gates
- [ ] Test signing/preproduction signing path matches the VM's Secure Boot setting.
- [ ] KMDF Verifier enabled for KMDF drivers; Driver Verifier standard options enabled for the assigned driver.
- [ ] Load, bind device, open handle, normal IOCTL, close, stop/unload; verify no leaked objects or pending requests.
- [ ] Oversized, zero-length, truncated, misaligned, and unknown-IOCTL requests return documented errors without crashes.
- [ ] Concurrent calls, cancellation, close-during-I/O, surprise removal, sleep/resume, and driver unload.
- [ ] Bugcheck capture via WinDbg/KDNET; analyze dump with the matching symbols.
- [ ] DebugView/WPP/TraceLogging and network/file/registry side effects recorded.
- [ ] Restore VM checkpoint and repeat the critical test from a clean boot.

## Evidence to report
Commit SHA, build log, test binary SHA-256, Windows build, verifier settings, commands, results, crashes, and any untested hardware/power state. A driver that only compiled or passed one IOCTL is not "working".
