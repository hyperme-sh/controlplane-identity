"""Run the tag step against a local command stub in the read-only package job."""
import os
from pathlib import Path
import subprocess
import textwrap

import pytest

WORKFLOW = (Path(__file__).resolve().parents[1] / '.github/workflows/package.yml').read_text()
JOB = WORKFLOW.split('\n  tag:\n', 1)[1]
STEP = textwrap.dedent(JOB.split('        run: |\n', 1)[1])
STUB = r"""
gh() {
  case "$*" in
    *contents/pyproject.toml?ref=qualified*) printf '[project]\nversion = "%s"\n' "$VERSION" ;;
    *--paginate*tags?per_page=100*) printf '%s\n' "$TAGS" ;;
    *compare/latest...qualified*) echo "$STATUS" ;;
    *"--method POST repos/hyperme-sh/controlplane-identity/git/refs"*) echo "$*" ;;
    *) echo "Unexpected request" >&2; return 1 ;;
  esac
}
"""


def publish(tags='', version='0.16.1', status='ahead'):
    return subprocess.run(
        ['bash', '-c', STUB + STEP], capture_output=True, text=True, check=False,
        env=dict(PATH=os.environ['PATH'], GITHUB_SHA='qualified', TAGS=tags,
                 VERSION=version, STATUS=status),
    )


def test_tag_job_is_isolated_and_push_only():
    assert 'needs: package' in JOB
    assert "github.event_name == 'push'" in JOB
    assert "github.ref == 'refs/heads/main'" in JOB
    assert "github.repository == 'hyperme-sh/controlplane-identity'" in JOB
    assert 'runs-on: ubuntu-24.04' in JOB
    assert 'queue: max' in WORKFLOW
    assert WORKFLOW.count('contents: write') == 1
    assert 'uses:' not in JOB


def test_numeric_patch_across_pages_and_unrelated_tags():
    result = publish('v0.16.10 latest\nv0.24.0 other\nv0.16.9 older\nv0.16.11-rc.1 older')
    assert result.returncode == 0, result.stderr
    assert 'ref=refs/tags/v0.16.11 -f sha=qualified' in result.stdout


def test_first_patch_on_new_line():
    result = publish('v0.16.1 older', version='0.17.0')
    assert result.returncode == 0, result.stderr
    assert 'ref=refs/tags/v0.17.0 ' in result.stdout


@pytest.mark.parametrize('tags,status', [
    ('v0.16.1 qualified', 'identical'),
    ('v0.16.2 latest', 'behind'),
])
def test_replay_does_not_publish(tags, status):
    result = publish(tags, status=status)
    assert result.returncode == 0, result.stderr
    assert 'POST' not in result.stdout


def test_bad_version_and_unrelated_history_fail_closed():
    for result in (publish(version='next'), publish('v0.16.2 latest', status='diverged')):
        assert result.returncode != 0
        assert 'POST' not in result.stdout
