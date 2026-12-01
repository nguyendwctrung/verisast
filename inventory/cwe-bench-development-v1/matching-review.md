# Windows matching review for the four registered partial pairs

Status: approved for the four-pair technical run on 2026-11-30 (D-015).
The four pairs come from the existing partial manifest. The development
selection protocol still specifies a minimum of five pairs.

## Evidence and method

- Upstream identity and reference locations: CWE-Bench-Java snapshot
  `afe0ebd0adc237abb46255f9cd479b1d71819136`, `data/project_info.csv`
  and `data/fix_info.csv`.
- The local JDK declaration inventory and parameter review are indexed by
  `artifacts/cohort/od002-symbol-matches-f3bfd91969cb4870b9ae0af5530234c3/evidence.json`
  and `artifacts/cohort/od002-parameter-check-db3920693c9e4af685346f5a4ae272cb/evidence.json`.
  A unique parameter match is evidence for a candidate declaration range.
- IRIS evaluates paths intersecting vetted ground-truth locations.
  [IRIS, ICLR 2025, Metrics](https://arxiv.org/html/2405.17238).
  The pinned dataset describes both methods and class-level changes.
  [Pinned dataset documentation](https://raw.githubusercontent.com/iris-sast/cwe-bench-java/afe0ebd0adc237abb46255f9cd479b1d71819136/README.md#fix-info).
  [IRIS v2 contribution guidance](https://github.com/iris-sast/iris/blob/v2/data/contributing_cwe_bench_java.md#fix_infocsv)
  uses fixed-side line coordinates and describes changed existing methods.

## Declaration evidence by revision

| Project | Buggy unique / metadata rows | Fixed unique / metadata rows |
| --- | ---: | ---: |
| Plexus Utils | 1/1 | 1/1 |
| ActiveMQ | 1/1 | 1/1 |
| JSON Sanitizer | 2/3 | 3/3 |
| Commons Text | 12/14 | 12/14 |

The audit found 33 unique method matches across 38 revision rows. The five
remaining revision rows represent three unmatched declarations and two
class-only rows. A declaration match alone does not establish eligibility.

| Metadata row | Buggy observation | Fixed observation |
| --- | --- | --- |
| JSON Sanitizer `JsonSanitizerTest.testIssue13` | No declaration found in the stated class | Declaration found at 206–211 in the AST inventory |
| Commons Text `StringLookupFactory.toMap` | No declaration found in the stated class | Declaration found at 440–442 |
| Commons Text `InterpolatorStringLookup.toKey` | Declaration found at 42–44 | No declaration found in the stated class, despite the fixed commit recorded in metadata |
| Commons Text `StringSubstitutor` | Class range 218–1467 | Class range 220–1548 |

The pinned working-tree files independently confirm the declaration presence
and absence above. The local fixed checkouts lack their parent commit
objects. The public upstream history supplies additional evidence:

- [Apache Commons Text fix commit](https://github.com/apache/commons-text/commit/b9b40b903e2d1f9935039803c9852439576780ea)
  removes `InterpolatorStringLookup.toKey` and redirects its call sites to
  `StringLookupFactory.toKey`. The fixed Windows checkout declares that
  method on line 1219. This establishes relocation, while the pinned
  dataset still names the old path and class. The current provenance
  validator checks file membership per CVE, so that check alone cannot
  establish whether substituting this symbol is an approved mapping.
- `StringLookupFactory.toMap` is in the
  [Apache fixed source](https://raw.githubusercontent.com/apache/commons-text/b9b40b903e2d1f9935039803c9852439576780ea/src/main/java/org/apache/commons/text/lookup/StringLookupFactory.java)
  and absent from the corresponding buggy file. Use Windows checkout
  ranges for matching because upstream line coordinates can differ.
- [OWASP JSON Sanitizer fix commit](https://github.com/OWASP/json-sanitizer/commit/f3512bab078af3f5c533dacc2d410add8c0c1124)
  already shows `testIssue13` in the parent-side context. The patch adds a
  different test immediately afterward. The absence of `testIssue13` from
  the pinned buggy snapshot does not establish that this fix introduced it.
- The Commons Text commit shows class documentation changes for
  `StringSubstitutor`. This supports tracking the metadata row, while
  providing no basis to use its entire declaration range as a matching
  interval. IRIS v2 still carries the class-only row and the old `toKey`
  identity in its [fix metadata](https://raw.githubusercontent.com/iris-sast/iris/v2/data/fix_info.csv).

## Candidate for extending the development scope

DSpace (`DSpace__DSpace_CVE-2016-10726_4.4`, CWE-22) is the first entry in
the reviewed discovery input
`artifacts/cohort/cwe-bench-discovery-20261118-02/candidates.jsonl`. Its
repository is distinct from the four registered partial pairs. It is a
candidate to review if development scope is expanded. No selection is frozen.

The pinned metadata lists one method, `setup(SourceResolver,Map,String,Parameters)`
in `dspace-xmlui/src/main/java/org/dspace/app/xmlui/cocoon/SafeResourceReader.java`.

| Role | Verified commit | Observed declaration |
| --- | --- | --- |
| Buggy | `ca4c86b1baa4e0b07975b1da86a34a6e7170b3b7` | 33–66 |
| Fixed | `4239abd2dd2ae0dedd7edc95a5c9f264fdcf639d` | 40–76 |

Both Windows worktrees are clean with upstream origin, and current file
SHA-256 values match the
`artifacts/cohort/od002-dspace-symbol-reviewed-65f988d211434bc48c34c5eac3527ba4/evidence.json`
record. Both extraction sessions report exit code zero with finalized
CodeQL databases and exactly one matching target path in each source archive.
This gives extraction evidence. The experiment runner still requires its
scan-manifest format, and repository/fix-family isolation must be reviewed
before any development admission.

## Coverage of the four-pair draft

All 16 file/revision entries referenced by the 30 draft symbol intervals
match exactly one entry in their respective CodeQL source archives. The
archived file content matches the pinned Windows worktree after normalizing
CRLF to LF. All draft source and evidence hashes were independently
rechecked. The runner's reviewed-unit schema and metadata provenance
checks also pass for the draft.

The source archives for ActiveMQ buggy and both JSON Sanitizer roles are
available from the OD-002 extraction sessions. These three sessions lack
the complete scan manifest required by experiment preflight. The other
five roles have scan manifests. This distinguishes coverage evidence from
preflight readiness and leaves the matching draft pending research approval.

## Frozen technical-run scope

The user approved option 1: the four registered pairs, eight units and 30
intervals, with all four exception rows outside scoring for this run.
The intervals and exclusions are identical to the proposal in
`matching-draft.json`. Upstream metadata is unchanged.

The runner-compatible array is [reviewed-units.json](reviewed-units.json).
Its SHA-256 is `c64e122a21278580b51f4822ff4d1ff91749adcd8b154bba9efe1dc2b9355dcd`.
This approval settles the matching scope for the technical run. Development
cohort admission and experiment preflight remain separate.
