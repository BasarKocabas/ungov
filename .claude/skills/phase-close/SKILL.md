---
name: phase-close
description: Close a phase of docs/IMPLEMENTATION_GUIDE.md - check every acceptance criterion against evidence, record measurements, update CHANGELOG and DECISIONS, and commit.
disable-model-invocation: true
argument-hint: "<phase number>"
---

Close phase $ARGUMENTS of `docs/IMPLEMENTATION_GUIDE.md`.

1. **Checklist.** Copy the phase's acceptance criteria from section 13. For each one, name the
   evidence: a test name (run it), a recorded measurement, or "manual" with the steps you ran
   and what you saw. Anything without evidence is a gap: do it now or report it. Never mark a
   criterion met from memory.
2. **Measurements.** Run the benchmarks, fuzz targets (`cargo +nightly fuzz run <target> -- -max_total_time=600`)
   and load tests the phase asks for. Record numbers, hardware and method under
   "Measurements" in `docs/DECISIONS.md`.
3. **Invariant review.** Run the `invariant-reviewer` agent on the phase's diff
   (`git diff <phase start commit>..HEAD`). Fix confirmed findings.
4. **Docs.** VERIFY results, deviations from the guide and owner questions in DECISIONS.md;
   a CHANGELOG section for the phase; update the Status line in `CLAUDE.md`.
5. **Ship.** `./ci.sh` passes, then commit. Report the checklist with its evidence, any known
   limitations, and open owner questions.
