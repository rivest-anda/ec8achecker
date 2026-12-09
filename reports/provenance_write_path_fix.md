T559 - EC8AChecker: the provenance write path now rejects a sidecar or bundle out target that leaves the bundle root
=====================================================================================================================
Date:   9 December 2026, 12:02 WAT (AgentClock, source ntp+monotonic, offset 0.0 s)
Repo:   /home/rivest/work/repos/ec8achecker
Branch: t542-provenance-path-guard, base commit 0c2266d ("provenance: reject metadata
        paths outside the bundle root (T542)")
Scope:  local commit only (257d400). Nothing pushed and nothing forced. Two remotes are
        configured, origin at git@github.com:rivest-anda/ec8achecker.git and upstream at
        git@github.com:andalabx/ec8achecker.git, and `git branch -r --contains HEAD` returns
        empty, so the commit sits on no remote-tracking ref.
Ticket: T559, closing the write-path gap that T551 proved at 0c2266d (findings 4 and 5).

Result
------
The write path now applies the same containment test that the read guard applies. The two
T551 fixtures that wrote outside the bundle before now raise one `ValueError` each before any
byte reaches the target, and both exit 0. The T551 control still exits 0, `make check` is 74
tests, OK, exit 0, and `tests/test_provenance_path_guard.py` is byte-identical to the base
commit (sha256 a96990333854f670df74a31b0fa09057d5448b5dfa1c929ec68b678466932aff on both
sides). I made one substitution inside the fixture itself and I state it here rather than let
a reader find it: the fixture's verdict used to accept any error whose text began
`ValueError: metadata path`, and it now compares each fixture against its own full expected
string, because the F3 sink is the PDF out target and its error names that. The new check is
stricter than the old one, and section "The fixture" below shows the measurement that forced
the change.

Evidence
--------
Exit code per fixture, before the fix at 0c2266d and after it. The fixture file was the T551
one on both sides for the "before" row, and the case layout under `--root` is the same on
both sides:

    fixture  before  after  before outcome              after outcome
    -------  ------  -----  --------------------------  -------------------------------
    f2       1       0      out-of-bundle write landed  expected ValueError, target unchanged
    f3       1       0      out-of-bundle write landed  expected ValueError, target unchanged
    control  0       0      traversal rejected          traversal rejected

The out-of-bundle target in each fixture, measured by the fixture itself with sha256, size,
inode and mtime_ns on both sides of the library call:

    f2  target  .../f2/escape/capture_target.json
        sha256  32dcaa8ce0d9d2d0333b8e2427023f8e856b60469729ffe4cda69bd18f5b257e
             -> 196e062e75e7e181a8cca3a0d60338d0c4c0bcf5f7f91ef6aac5491fce037940
        size    35 -> 47 bytes, inode unchanged (the link was followed and rewritten)
        after   sha256 32dcaa8c... on both sides, size 35 -> 35, changed False

    f3  target  .../f3/escape/out_target.pdf
        sha256  8b6b5c771747b9115226271b86e2092b42a6d52876006265b76f746b1b3b681b
             -> 3c82fb2318f0812b2e7c4e8f9c221935f21c9fb73cb85f5e459d983f8edbac67
        size    155 -> 4593 bytes, inode unchanged (reportlab truncated the target in place)
        after   sha256 8b6b5c77... on both sides, size 155 -> 155, changed False

The two error strings, exactly as the fixed library raised them, with `-> real` naming the
path the kernel would have written to:

    f2  ValueError: metadata path escapes bundle root:
        .../f2/bundle/metadata/0406d2f28543896d65433172fc5b08a977e10380776caabbf94fa1c22ed25107.capture.json
        -> .../f2/escape/capture_target.json

    f3  ValueError: bundle out path escapes bundle root:
        .../f3/out.pdf -> .../f3/escape/out_target.pdf

The control keeps the string the read guard already produced for a traversal name, unchanged:
`ValueError: metadata path contains traversal: ../escape/outside.json`.

Full transcript with every command and its raw output: `reports/t559_write_path_transcript.txt`
(518 lines, sha256 6164edadebefa7013475074aeb7c9c59ad42cb171ff521f469edb66ff861471f).
Section 8 of that transcript re-runs the three fixtures from the committed tree at 257d400,
records the empty read-path diff against 0c2266d, the 74-test OK run and the empty
`git branch -r --contains HEAD`.
The full suite output of the pre-commit run is `reports/t559_make_check.txt`. The fixture
trees are kept under
`/home/rivest/work/security/oss-research/pass2/analysis/t559_fixtures/` as `before/`, `after/`,
`t551_grader_against_fix/`, `post_commit/` and `cli/`, so the cited paths survive this session.

What was wrong
--------------
The guard at 0c2266d runs on the read side only. `resolve_metadata_file` is called from
`FirstSeenLog.verify` and from the metadata block of `build_bundle`, and both callers only
read. Two write sinks never reached it:

1. `FirstSeenLog.append` opens `<meta_dir>/<digest>.exiftool.json` with `wb` and
   `<meta_dir>/<digest>.capture.json` with `w`. A symlink pre-placed at either name is
   followed, so the write lands outside the bundle and the bundle keeps a record that points
   at a file it does not own.
2. `build_bundle` passes its `out` argument to `canvas.Canvas`, and `save()` opens that path
   with `wb`. A symlink at the out path is truncated in place, so the target outside the
   bundle is destroyed and replaced with the PDF.

The second sink is the more damaging one, because truncation in place destroys the earlier
file rather than adding to it. Both are listed as findings 4 and 5 in the T551 record.

The change
----------
One helper, `guard_write_path(root, path, label="metadata path")` at
`naijaocr_prov/provenance.py:417`. It resolves the target with `realpath`, compares it with
`realpath` of the root using `commonpath`, and raises
`ValueError(f"{label} escapes bundle root: {target} -> {real}")` when the target is outside.
That is the same test and the same sentence shape as the read guard, so a caller can catch
one exception type and read one message family. `realpath` collapses a link at the target and
a link at any parent directory, which is why a symlinked `delivery/` directory is rejected by
the same code.

Three call sites:

1. `FirstSeenLog.append`, the exiftool sidecar, before `open(meta_file, "wb")`.
2. `FirstSeenLog.append`, the capture sidecar, before `open(capture_file, "w")`.
3. `build_bundle`, immediately before `c.showPage()` and `c.save()`.

The root for the sidecar and for the out path is `os.path.dirname(log.log_path)`, which is
the root the read guard already uses. That keeps one definition of the bundle in the code.

The position of the third call is deliberate. A guard at the top of `build_bundle` would have
raised the out-path error for the three read-path fixtures, because those fixtures pass
`out.pdf` beside the log directory and expect the metadata error, and the ticket requires the
read-path fixtures to stay unchanged. Reportlab writes nothing before `save()`, so the
save-time position still refuses before the first byte. I measured that rather than assumed
it: a canary target of 68 bytes behind a symlink is unchanged at 68 bytes after
`canvas.Canvas()` plus `drawString()`, and becomes 1325 bytes after `save()`.

The fixture
-----------
`tests/test_provenance_write_path.py` changed in three ways, and the diff against the T551
file is in section 2 of the transcript.

1. The verdict compares each fixture against that fixture's own full expected string, built
   from the sink path and the real path it resolves to. The T551 check accepted a prefix,
   `ValueError: metadata path`, which F2 satisfies and F3 cannot, because F3's sink is the
   PDF. The measurement: the untouched T551 grader, run against the fixed library from a
   temporary copy inside `tests/`, scores F2 at exit 0 and then aborts F3 at exit 2 with
   `RuntimeError: fixture outcome is neither an accepted write nor a guard rejection`. A
   correct fix would therefore have read as a harness fault. Per-fixture exact strings cover
   both sinks and also pin the real path, which the prefix did not.
2. The module is now in `TEST_FILES`, so `make check` gates the fix. The ticket describes
   exit codes as the fixture's verdict, and `unittest` cannot read an exit code, so
   `WritePathFixtureTest` runs the three fixtures as subprocesses and asserts exit 0.
3. Three unit tests cover what the two fixtures do not: a symlinked exiftool sidecar, which is
   the sidecar the record actually names and which F2 does not exercise; a symlinked parent
   directory, so the escape is not limited to a link at the leaf; and one legitimate bundle
   written inside the root, which reads back as one page with a matching sha256.

Tests
-----
The suite runs are on the tree that became 257d400, before the commit, and section 8 of the
transcript repeats them on the committed tree with the same result.

    $ make check PYTHON=python3.12
    Ran 74 tests in 25.433s
    OK
    exit 0

    $ python3.12 -m unittest tests.test_provenance_path_guard -v
    Ran 4 tests in 0.128s
    OK
    exit 0

    $ python3.12 tests/test_provenance_write_path.py f2|f3|control --root <dir>
    exit 0, exit 0, exit 0

    $ python3.12 -m unittest tests.test_provenance_write_path -v
    Ran 6 tests in 1.370s
    OK

What the CLI does now, and the decision I did not take alone
-----------------------------------------------------------
The documented command `python3.12 -m naijaocr_prov bundle LOG IMAGE OUT.pdf` goes through
`build_bundle`, so the rule applies to it. Measured on the fixture tree:

    ingest, log in logdir/                             exit 0
    bundle, out inside logdir/                          exit 0, one page, 4836 bytes
    bundle, out in outside/                             exit 1, ValueError: bundle out path
                                                        escapes bundle root, no file created

The consequence is that a bundle can now only be written inside the log's directory. That
follows the ticket's rule and the root the read guard uses, and it matches every recorded
invocation I could find, including the T532 run that wrote `cli/bundle.pdf` beside
`cli/first_seen.jsonl`. It does narrow what `README.md:89` says, and narrowing a documented
command is a product decision I am not taking on my own. I implemented the rule the ticket
states and I am naming the decision for confirmation:

    Decision for Anda: should the CLI keep the out path inside the log directory, or should
    `bundle` take an explicit out root so a PDF can be delivered elsewhere without relaxing
    the sink rule? Either answer changes README.md line 89 and the CLI help text.

Limitations and what I did not verify
-------------------------------------
1. The suite ran under python3.12 only. This host's python3 is 3.14.9 and it has no
   reportlab, so `make check` under the default `PYTHON ?= python3` cannot import the bundle
   module. python3.12 is the interpreter the T532 record used, and the ten files are green
   there. I did not install reportlab into 3.14.
2. The log file and its lock file are not guarded. A symlinked `first_seen.jsonl` or
   `first_seen.jsonl.lock` still writes outside the bundle, because this ticket names the
   sidecar and the bundle out target. I confirmed the gap by reading the code and I did not
   measure it.
3. The guard runs at the save boundary, so reportlab's in-memory render work still happens
   before the rejection. No bytes and no file are created, but the render cost is paid.
4. `guard_write_path` compares path strings after `realpath`. On this host there is one
   filesystem and no bind mount under the fixture trees, so a mount that hides a path from
   the string comparison was not tested.
5. The T551 fixture file was untracked at the base commit, so a git diff of it does not
   exist. I rebuilt the T551 version by reversing my four edits, and the result is 12206
   bytes over 341 lines, which matches what the original file reported before I touched it.
   The rebuilt copy is `t551_fixture_original.py` under the fixture root, and the diff in
   the transcript is against that copy.
6. Timestamps in the fixtures come from the library under test. The only external time
   reference is AgentClock, quoted at the top of this report.

Next actions
------------
1. Confirm the CLI decision above, then add one sentence to `README.md:89` naming where the
   bundle may be written, because the current text leaves it open and the code no longer
   does.
2. Open a ticket for the log path and the lock path, because a symlinked log file still
   writes outside the bundle root and the same helper covers it.
3. Add the exiftool sidecar as a named fixture, so the fixture set covers every write sink
   and not only the capture sidecar and the PDF.

Files changed
-------------
    Makefile                    TEST_FILES gains tests/test_provenance_write_path.py
    naijaocr_prov/provenance.py guard_write_path plus its two call sites in append
    naijaocr_prov/bundle.py     guard before save, import of the helper
    tests/test_provenance_write_path.py   new in the tree, exact-string verdict,
                                subprocess fixture test, three unit tests
    reports/provenance_write_path_fix.md  this report
    reports/t559_write_path_transcript.txt   the fixture and suite transcript
    reports/t559_make_check.txt   the full make check output

Governance
----------
The work is a local commit on t542-provenance-path-guard, the branch the ticket names. The
commit is 257d400, and this report was corrected in a second local commit after the
transcript gained its post-commit section. I checked the push state rather than assumed it:
the repository has origin and upstream remotes, and `git branch -r --contains HEAD` returns
empty, so the commit is on no remote-tracking ref. No egress left the host apart from
AgentClock's NTP sync. The fixture trees live outside the repository under
`/home/rivest/work/security/oss-research/pass2/analysis/t559_fixtures/` so the before and
after states stay readable after the commit. Every number in this report came from a command
whose output is in `reports/t559_write_path_transcript.txt`; where a number is a single
measurement rather than a repeated one, the section says so.
