# NaijaOCR - one entry point for the test suite.
#
# `make check` runs the ten test files that pin the record schema, the reader
# entry point, the header-only pixel budget, the HTTP route, the 422 error-key contract,
# the three T377 hostile fixtures against that budget, the production WSGI entry point,
# the provenance hash chain plus evidence bundle, the T542 metadata path guard, and the
# T559 write-path fixtures that hold the sidecar and bundle out sinks to the same root,
# under the standard library runner only (no pytest dependency), and exits non-zero
# if any test fails.
#
# `make check-smoke` runs the section 9 smoke test added in T485, so the runbook's one
# request is one word away from the test suite instead of a script an operator has to
# remember. It starts waitress on a free loopback port, posts the sample sheet once, and
# compares status, Server header, byte count and sha256 against the figures pinned in
# scripts/smoke.sh. Nothing is deployed and no fixed port is used.

PYTHON ?= python3

TEST_FILES = \
	tests/test_record_schema.py \
	tests/test_reader_extract.py \
	tests/test_image_budget.py \
	tests/test_hostile_fixtures.py \
	tests/test_web_http.py \
	tests/test_web_error_keys.py \
	tests/test_wsgi_entry.py \
	tests/test_provenance_tamper.py \
	tests/test_provenance_path_guard.py \
	tests/test_provenance_write_path.py

.PHONY: check
check:
	$(PYTHON) -m unittest $(TEST_FILES)

# `make check-matrix` runs the suite under both interpreters, because the pixel budget's
# result once depended on the Pillow release. The script prints each interpreter and
# Pillow version and exits non-zero if either run is red; see scripts/check_pillow_matrix.sh.
.PHONY: check-matrix
check-matrix:
	scripts/check_pillow_matrix.sh

# `make check-smoke` runs the section 9 request through scripts/smoke.sh and exits with its
# status, so a figure that no longer matches the pinned body is a red make target. The
# script picks the first interpreter that can import waitress (.venv, python3.12, python3);
# pass --python through SMOKE_ARGS to override that. SMOKE_ARGS is the only way to reach the
# script's negative run, which is how the red path was proved:
#   make check-smoke SMOKE_ARGS="--record-fixture /tmp/mutated_record.json"
SMOKE_ARGS ?=

.PHONY: check-smoke
check-smoke:
	scripts/smoke.sh $(SMOKE_ARGS)

# `make check-smoke-matrix` runs the section 9 smoke test under three interpreters: the
# repository `.venv`, python3.12 and python3.14. One row proves the target by hand; three
# rows prove the pinned body does not depend on the interpreter, which is what the pixel
# budget's history and the cp314 rpds-py hash in requirements-prod.txt both make worth
# checking. The script prints each row and exits non-zero if any is red; see
# scripts/check_smoke_matrix.sh, which takes `label=interpreter` rows and PY314_PYTHON.
.PHONY: check-smoke-matrix
check-smoke-matrix:
	scripts/check_smoke_matrix.sh
