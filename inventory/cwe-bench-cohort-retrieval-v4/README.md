# Four-pair CWE-Bench retrieval source inventory

This inventory supplies official-source snapshots for the D-015 technical
scope. It covers CWE-22, CWE-78, CWE-79, and CWE-94. It does not authorize
Variant C or change the existing OWASP pilot.

`acquisition.json` records retrieval timestamps and SHA-256 values for six
source files and both license files. `sources.jsonl` pins the twelve
selected sections, Java scope, and query IDs found in the installed
CodeQL Java query pack 1.11.10. `query-suite-evidence.json` records the
actual suite resolution and query hashes used by the v4 contracts. `audit-scope.json`
pins the partial manifest, reviewed units, feasibility evidence, and
eight revisions. Keep the audit scope separate from retrieved text.

The first ingestion screen at
`artifacts/rag/cwe-bench-cohort-screen/20261130T095620182803Z` excluded
the OWASP XSS source on the generic marker `patch`. The scope now records
a raw-hash-bound review of both occurrences, which describe maintenance
in general. Target identifiers remain blocking even when their text
also occurs in a reviewed generic marker. The second screen at
`artifacts/rag/cwe-bench-cohort-screen/20261130T095744099183Z` passed
with six sources and twelve chunks.

`chunk-audit.json` records the subsequent exact-text review and SHA-256 for
each of the twelve chunks. The separate
`../retrieval-development-cwe-bench-v4/` inventory preregisters four queries
per CWE and hashes the query and judgment files. Its per-CWE protocols bind
the corpus and chunk-audit hashes before evaluation.

The first evaluation (`20261130T101640239478Z`) encountered Ollama HTTP
413 for two full mitigation sections. The revised source manifest
`sources-context-v2.jsonl` bounds those sections at 3,000 characters.
`chunk-audit-context-v2.json` approves 18 chunks and records parent IDs
and exact text offsets for each derived part. The two source snapshots,
all other chunks, the 16 query texts, and ranking settings were retained.
The revised registration in `../retrieval-development-cwe-bench-v4-context-v2/`
records the judgment remapping performed before the repeat evaluation.

The eight runs at
`artifacts/rag/cwe-bench-cohort-evaluation/20261130T102211408895Z`
all reached Hit@3 of 1.0 with zero bundle errors and matching canonical
records within each CWE. The v4 mapping is
`../variant-contracts/cwe-bench-partial-v4.json`. Use the mapping for
the partial CWE-Bench technical cohort only. The CodeQL feasibility,
ingestion, and evaluation artifacts referenced by that mapping are local
evidence and must be retained at their referenced paths.
