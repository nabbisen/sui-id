"""0.103.0 stage 1 Part C/D self-tests for the job wiring in
`.github/workflows/publish.yml`.

No YAML library: this project's own scripts never `import yaml` (it is
not installed under `python3.14`, the interpreter every script here is
run with; `scripts/check-gate-inputs.sh` reads workflow files the same
way, with `grep`/regex against the exact hand-written shape, not a
parser). A job's own block is extracted the same way: from its `  name:`
line at two-space indent to the next line at that same indent that
introduces another job, or end of file.

Two things neither `scripts/check-gate-inputs.sh` (A3.4, which checks
action pinning and the [actions] manifest, not the job graph) nor
`scripts/check-publish-preconditions.py`'s own tests (which exercise
the script in isolation, never the workflow file that calls it) had a
test for before 0.103.0 stage 1 Part C/D:

  - `verify` lists `audit` in its own `needs:` (Part C item 1) --
    without it, `verify` could run, and mint nothing's way to a
    refusal, before a fresh Security audit scan of the tagged commit
    has even started.
  - `verify`'s own steps call `scripts/check-priorities.py` (Part D) --
    without it, a release could pass every other precondition while
    silently skipping the priority the table says it should carry.

Run as: python3.14 -m unittest scripts.tests.test_publish_workflow_wiring
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "publish.yml"

JOB_HEADER_RE = re.compile(r"^  ([a-zA-Z0-9_-]+):\s*$", re.MULTILINE)


def job_block(text: str, job: str) -> str:
    """The text of `jobs.<job>`'s own block: from its own two-space-indent
    header line to the next such header (another job) or end of file."""
    headers = list(JOB_HEADER_RE.finditer(text))
    for i, m in enumerate(headers):
        if m.group(1) == job:
            start = m.end()
            end = headers[i + 1].start() if i + 1 < len(headers) else len(text)
            return text[start:end]
    raise AssertionError(f"no job named {job!r} found in {WORKFLOW_PATH}")


class PublishWorkflowWiring(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW_PATH.read_text(encoding="utf-8")

    def test_audit_job_exists_and_calls_the_reusable_workflow(self) -> None:
        block = job_block(self.text, "audit")
        self.assertIn("uses: ./.github/workflows/audit.yml", block)

    def test_verify_needs_audit(self) -> None:
        block = job_block(self.text, "verify")
        m = re.search(r"^\s*needs:\s*(.+)$", block, re.MULTILINE)
        self.assertIsNotNone(m, "verify has no needs: line at all")
        self.assertIn("audit", m.group(1))

    def test_verify_calls_check_priorities(self) -> None:
        block = job_block(self.text, "verify")
        self.assertIn("scripts/check-priorities.py", block)

    def test_verify_still_calls_check_publish_preconditions(self) -> None:
        # Not new to this stage, but the same block is where the other
        # two assertions look -- confirms job_block() itself is finding
        # the right job, not matching on a name collision.
        block = job_block(self.text, "verify")
        self.assertIn("scripts/check-publish-preconditions.py", block)

    def test_job_block_does_not_leak_into_the_next_job(self) -> None:
        # check-priorities.py is only ever invoked in verify's own
        # block, never mentioned in audit's (unlike
        # check-publish-preconditions.py, which audit's own comment
        # names in prose -- a true positive for an assertion on that
        # string, not a bug in job_block()).
        block = job_block(self.text, "audit")
        self.assertNotIn("check-priorities.py", block)


if __name__ == "__main__":
    unittest.main()
