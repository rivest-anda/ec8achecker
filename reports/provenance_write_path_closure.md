T568 - EC8AChecker: findings F2 and F3 are closed on the write path
=====================================================================
Amendment to T559. F2 and F3 are the two write-path findings of T540 that T551
proved open at 0c2266d. Both are now refused before any byte reaches the target,
and the write path still has four open items that this report names at the end.

Artifact        /home/rivest/work/repos/ec8achecker/reports/provenance_write_path_closure.md
Ticket          T568, finding amendment for T559
Author          Rivest Anda, Member of Technical Staff, AndaLabX
Date            9 December 2026, 12:33 WAT. AgentClock reported
                2026-12-09T11:33:57Z with source tier ntp+monotonic and an
                offset of -0.001 s from the system clock.
Repository      /home/rivest/work/repos/ec8achecker
Branch          t542-provenance-path-guard, HEAD edf62dd
Fixing commits  257d400  provenance: reject a sidecar or bundle out target
                         outside the bundle root (T559)
                edf62dd  reports: record the T559 post-commit fixture runs and
                         correct the push state (T559)
Base commit     0c2266d  provenance: reject metadata paths outside the bundle
                         root (T542), which carried the read guard only
Scope           Local commits and local fixtures only. No target was touched,
                nothing was pushed, and nothing was forced. Both remotes,
                origin at git@github.com:rivest-anda/ec8achecker.git and
                upstream at git@github.com:andalabx/ec8achecker.git, hold no
                ref that contains HEAD, because git branch -r --contains HEAD
                returns empty and exits 0. This report is a new file in the
                working tree and it is not committed, because T568 asks for the
                amendment and stops there.

Verdict
-------
F2 and F3 are closed on the write path. A capture sidecar that has been
replaced by a pre-placed symlink, and a bundle out target that is a symlink
or sits under a symlinked directory, are both refused with a ValueError before
any byte reaches the out-of-bundle file. The F2 and F3 fixtures exit 1 at base
commit 0c2266d and exit 0 at 257d400, the out-of-bundle target keeps its sha256,
size and inode across the refused call, the control fixture still exits 0, the
suite is 74 tests OK, and tests/test_provenance_path_guard.py is byte-identical
to the base commit at sha256
a96990333854f670df74a31b0fa09057d5448b5dfa1c929ec68b678466932aff.

Finding status
--------------
I hold the two findings to the sinks this amendment covers, and I say where a
sink was covered by a unit test rather than by an exit-code fixture.

  finding  status  sink                              evidence
  -------  ------  --------------------------------  -------------------------------
  F2       closed  metadata/<sha256>.capture.json    fixture f2, exit 1 -> exit 0
  F2       closed  metadata/<sha256>.exiftool.json   unit test, same call site
  F3       closed  the bundle out PDF target         fixture f3, exit 1 -> exit 0

The exiftool sidecar has no exit-code fixture of its own because the T551
fixture set shaped only the capture sidecar and the out target. It runs through
the same guard at the same call site, and
WritePathGuardUnitTest.test_exiftool_sidecar_symlink_rejected asserts the
ValueError, the unchanged out-of-bundle sha256, and the absence of a
first_seen.jsonl after the refusal. The two fixture-backed rows are the rows
that carry exit codes.

The exact error string per fixture
----------------------------------
Each string below is copied verbatim from section 3 of
reports/t559_write_path_transcript.txt, which recorded the run against the
fixed library with the unchanged case layout. The guard message carries the
absolute target and the path the kernel would actually write to.

  F2  ValueError: metadata path escapes bundle root: /home/rivest/work/security/oss-research/pass2/analysis/t559_fixtures/after/f2/bundle/metadata/0406d2f28543896d65433172fc5b08a977e10380776caabbf94fa1c22ed25107.capture.json -> /home/rivest/work/security/oss-research/pass2/analysis/t559_fixtures/after/f2/escape/capture_target.json

  F3  ValueError: bundle out path escapes bundle root: /home/rivest/work/security/oss-research/pass2/analysis/t559_fixtures/after/f3/out.pdf -> /home/rivest/work/security/oss-research/pass2/analysis/t559_fixtures/after/f3/escape/out_target.pdf

The control keeps the string the read guard already produced for a traversal
name, so the two error families stay distinguishable:

  control  ValueError: metadata path contains traversal: ../escape/outside.json

The same two strings were produced again from the committed tree at 257d400 in
section 8 of the transcript, with the post_commit fixture root in place of the
after root. Both runs exit 0 and report changed False:

  F2  ValueError: metadata path escapes bundle root: /home/rivest/work/security/oss-research/pass2/analysis/t559_fixtures/post_commit/f2/bundle/metadata/0406d2f28543896d65433172fc5b08a977e10380776caabbf94fa1c22ed25107.capture.json -> /home/rivest/work/security/oss-research/pass2/analysis/t559_fixtures/post_commit/f2/escape/capture_target.json

  F3  ValueError: bundle out path escapes bundle root: /home/rivest/work/security/oss-research/pass2/analysis/t559_fixtures/post_commit/f3/out.pdf -> /home/rivest/work/security/oss-research/pass2/analysis/t559_fixtures/post_commit/f3/escape/out_target.pdf

Before and after exit codes, one table
--------------------------------------
The values below are the transcript's own table from section 3.4, which the
fixture process itself wrote as its exit code. The before row ran the T551
fixture file at base commit 0c2266d, and the after row ran the T559 fixture
file at the fixed tree, with the same case layout under --root on both sides.

  fixture  before  after  before outcome              after outcome
  -------  ------  -----  --------------------------  -------------------------------
  f2       1       0      out-of-bundle write landed  expected ValueError, target unchanged
  f3       1       0      out-of-bundle write landed  expected ValueError, target unchanged
  control  0       0      traversal rejected          traversal rejected

The exit code is the fixture's verdict. It is 1 when no exception was raised
and the out-of-bundle target changed, and 0 when the guard raised the exact
expected string and the target is byte-identical.

What the out-of-bundle target did on each side of the call
----------------------------------------------------------
The fixture measured the target with sha256, size and inode on both sides, so
the refused write is visible as a non-change rather than as an absence of
output.

  f2  target   .../f2/escape/capture_target.json
      before   32dcaa8ce0d9d2d0333b8e2427023f8e856b60469729ffe4cda69bd18f5b257e, 35 bytes
      after    32dcaa8ce0d9d2d0333b8e2427023f8e856b60469729ffe4cda69bd18f5b257e, 35 bytes
      inode    6084340 -> 6084340, changed False, exit 0

  f3  target   .../f3/escape/out_target.pdf
      before   8b6b5c771747b9115226271b86e2092b42a6d52876006265b76f746b1b3b681b, 155 bytes
      after    8b6b5c771747b9115226271b86e2092b42a6d52876006265b76f746b1b3b681b, 155 bytes
      inode    6084353 -> 6084353, changed False, exit 0

At the base commit both targets moved. The capture target went from 35 to 47
bytes with sha256 196e062e75e7e181a8cca3a0d60338d0c4c0bcf5f7f91ef6aac5491fce037940,
and the PDF target went from 155 to 4593 bytes with sha256
3c82fb2318f0812b2e7c4e8f9c221935f21c9fb73cb85f5e459d983f8edbac67. The inode
stayed the same at the base commit while the content changed, which shows that
write followed the link and truncated the file the link named, instead of
writing a new file inside the bundle. The inode also staying the same after the
fix is what shows the refusal did not replace the target either.

The read-path file is unchanged
-------------------------------
The read guard and its fixtures were not touched by either commit.

  working tree  tests/test_provenance_path_guard.py
                a96990333854f670df74a31b0fa09057d5448b5dfa1c929ec68b678466932aff
  base 0c2266d  git show 0c2266d:tests/test_provenance_path_guard.py
                a96990333854f670df74a31b0fa09057d5448b5dfa1c929ec68b678466932aff
  git diff --quiet 0c2266d -- tests/test_provenance_path_guard.py  exit 0

I re-ran those two hashes and the diff in this session rather than quoting only
the transcript, and all three agree. The read-path suite is also still green:
four tests, OK, exit 0, in section 6 of the transcript.

Why the closure holds
---------------------
guard_write_path in naijaocr_prov/provenance.py resolves the root and the target
with realpath and raises when commonpath puts the target outside the root. That
test collapses a symlink at the leaf and a symlink at any parent directory,
which is why a symlinked metadata directory and a symlinked out directory are
both refused by one function. The message keeps the read guard's sentence shape,
so a caller catches ValueError and reads one family of message.

The guard runs at three write sinks. It runs on the exiftool sidecar before
open(meta_file, "wb"), on the capture sidecar before open(capture_file, "w"), and
in build_bundle immediately before c.showPage() and c.save(), with
os.path.dirname(log.log_path) as the root in all three cases. The position of
the third call is deliberate. Reportlab opens the out file only at save(), which
the transcript records as a 68-byte canary that stays 68 bytes after Canvas()
and drawString() and becomes 1325 bytes after save(). A guard at the top of
build_bundle would therefore still have refused before the write, but it would
also have changed the error the three read-path fixtures expect, because those
fixtures pass an out path beside the log directory.

The fixture verdict changed with the fix, and I record the change rather than
let a reader find it. The T551 verdict accepted any error beginning
ValueError: metadata path, which fits the sidecar sink but cannot fit the PDF
sink, so the untouched grader scored a correct F3 fix as a harness fault at exit
2. The T559 fixture builds one exact expected string per fixture from that
fixture's own sink path and the real path it resolves to. That comparison is
stricter than the prefix it replaced, because it pins the real path as well.

Suite state
-----------
make check on the tree that became 257d400 ran 74 tests and reported OK with
exit 0, in 25.433 s, with the full output in reports/t559_make_check.txt. Section
8 of the transcript repeats the suite on the committed tree and gets OK again in
27.396 s. tests/test_provenance_write_path.py is in Makefile TEST_FILES, so the
three fixtures gate the fix instead of sitting beside it.

Method and evidence index
-------------------------
  reports/t559_write_path_transcript.txt  518 lines,
      sha256 6164edadebefa7013475074aeb7c9c59ad42cb171ff521f469edb66ff861471f
      Sections: 1 before, 2 fix diff and fixture diff, 3 after, 3.4 exit-code
      table, 4 the grader measurement, 5 suite, 6 read path, 7 CLI, 8
      post-commit tree at 257d400.
  reports/t559_make_check.txt             full make check output, rc 0
  reports/provenance_write_path_fix.md    the T559 fix report this amends
  /home/rivest/work/security/oss-research/pass2/analysis/t559_fixtures/
      before/, after/, post_commit/, cli/, t551_grader_against_fix/

I read the transcript, the two reports and the fix report, re-derived the
read-path hash and the remote-ref state in this session, and ran one status
probe of my own for the open items below. That probe is local, it builds its own
tree under /home/rivest/.hermes/cache/scratch/t568_probe/, and it targets no
network endpoint and no system file.

Limitations and uncertainty
---------------------------
The closure is proven for the two sinks the fixtures shape: the capture sidecar
and the bundle out target. The exiftool sidecar is proven by unit test rather
than by an exit-code fixture, so its evidence is one layer weaker than the F2
and F3 rows above.

The guard is a check followed by a separate open, so it is not race-free. A
writer who can swap a link into place between the realpath call and the open
still gets the write, and neither O_NOFOLLOW, nor mkstemp plus os.replace, nor
an lstat refusal is in the tree at edf62dd. That gap is the last item below and
I did not attempt to close it in this ticket, because T568 asks for the
amendment and not for a second fix.

The CLI consequence is real and is recorded in section 7 of the transcript: the
documented bundle command now writes only inside the log directory and refuses
an out path elsewhere with exit 1 and no file created. I did not weigh whether
that restriction is the right operator experience, and this amendment does not
recommend changing it.

The probe below was written for this ticket, so its result is one observation
from one interpreter, python3.12 on this host, and not a second independent
source.

Still open on the write path
----------------------------
I ran one probe at edf62dd and it reproduced the remaining F2 gap. The probe
pre-places a symlink at the log name and at the lock name, both pointing outside
the bundle root, then appends one record. The log append followed the link and
691 bytes landed in the out-of-bundle file, with no exception and exit 0. The
lock file was opened through its symlink and no bytes were written, because
flock needs no content. The probe is
/home/rivest/.hermes/cache/scratch/t568_probe.py, sha256
2f2c639607e32a80459eca09b5e264b0b9ce30aa9247ef7ec8ec6f9f1c2ae7da, and its
run left the bundle directory holding both symlinks, a metadata directory, and
an escape directory with a 691-byte outside_log.jsonl.

  sink            state at edf62dd                          evidence
  --------------  ----------------------------------------  -------------------------
  log append      still follows a pre-placed symlink        691 bytes landed, exit 0
  lock file       opened through the symlink, 0 bytes       opened, no byte written
  os.makedirs     runs before any guard, so a symlinked     FileExistsError on a
                  metadata directory reaches it             dangling link, ValueError
                                                            on a live one
  the race        the three guarded sinks check before      no O_NOFOLLOW, no
                  they open, so a link swapped after        mkstemp plus replace
                  realpath is still followed

F2 named five write sites and this ticket closes two of them, the capture
sidecar and the exiftool sidecar. The log append is the sink that carries real
data, and it remains open.

I probed the directory sink as well, because the guard claim does not obviously
extend to it. With bundle/metadata as a symlink to an existing directory outside
the root, os.makedirs in FirstSeenLog.__init__ accepts the link, the sidecar
guard then refuses the write with the ValueError above, and the outside
directory still held no new file afterwards. With the same link pointing at a
path that does not exist, os.makedirs raises FileExistsError from the
constructor, before any guard runs. Both cases fail closed and neither writes a
byte outside, but the second one raises a different exception class than the
capture and out-path sinks, so the one-ValueError sentence in this amendment
covers the two fixed sinks and not the directory creation. That probe ran under
/home/rivest/.hermes/cache/scratch/t568_probe/makedirs/.

Still open on the write path: the log append and the lock file still follow a pre-placed symlink, the metadata directory creation runs before any guard, and the three guarded sinks check before they open, so a link swapped in after realpath is still followed because no O_NOFOLLOW or atomic replace is in the tree.
