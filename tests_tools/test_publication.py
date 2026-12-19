import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

spec = importlib.util.spec_from_file_location('publication', Path(__file__).resolve().parents[1] / 'scripts/publish_container.py')
publication = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publication)
REVISION = 'a' * 40
IMAGE = 'sha256:' + 'b' * 64
LATEST = publication.REGISTRY_IMAGE + ':latest'
IMMUTABLE = publication.REGISTRY_IMAGE + ':sha-' + REVISION


def _mock_run_factory(change):
    calls = []
    def run(args, **kwargs):
        calls.append(args)
        check = kwargs.get('check', False)
        if args[1:3] == ['image', 'inspect']:
            target = args[-1]
            body = [{'Id': IMAGE if change != 'id' and not (change == 'remote' and target != IMAGE) else 'wrong',
                'Config': {'Labels': {'org.opencontainers.image.revision': REVISION if change != 'revision' else 'wrong'}}}]
            if change == 'immutable_conflict' and target == IMMUTABLE:
                body[0]['Id'] = 'sha256:' + 'd' * 64
            return SimpleNamespace(stdout=json.dumps(body))
        if args[1] == 'pull':
            if change == 'reuse' and args[-1] == IMMUTABLE:
                return SimpleNamespace(returncode=0, stderr='', stdout='')
            if change == 'immutable_conflict' and args[-1] == IMMUTABLE:
                return SimpleNamespace(returncode=0, stderr='', stdout='')
            if change == 'immutable_transient' and args[-1] == IMMUTABLE:
                return SimpleNamespace(
                    returncode=1,
                    stderr='error pulling image: dial tcp: i/o timeout',
                    stdout='',
                )
            if change == 'immutable_absent' and args[-1] == IMMUTABLE:
                return SimpleNamespace(
                    returncode=1,
                    stderr='Error response from daemon: manifest unknown: manifest unknown',
                    stdout='',
                )
            if change is None and args[-1] == IMMUTABLE:
                return SimpleNamespace(
                    returncode=1,
                    stderr='Error response from daemon: manifest unknown: manifest unknown',
                    stdout='',
                )
            if change == 'remote' and args[-1] == IMMUTABLE:
                return SimpleNamespace(
                    returncode=1,
                    stderr='Error response from daemon: manifest unknown: manifest unknown',
                    stdout='',
                )
            if change == 'push' and args[-1] == IMMUTABLE:
                return SimpleNamespace(
                    returncode=1,
                    stderr='Error response from daemon: manifest unknown: manifest unknown',
                    stdout='',
                )
            if change in ('push', 'remote'):
                return SimpleNamespace(returncode=0, stderr='', stdout='')
            return SimpleNamespace(returncode=0, stderr='', stdout='')
        if args[1] == 'push' and change == 'push':
            raise RuntimeError('push refused')
        if args[1] in ('tag', 'push'):
            return SimpleNamespace(returncode=0)
        if check:
            raise RuntimeError('command failed')
        return SimpleNamespace(returncode=0)
    run.calls = calls
    return run


def test_publication_plan_uses_latest_and_immutable_sha():
    plan = publication.publication_plan(REVISION, IMAGE)
    assert plan['targets'] == [LATEST, IMMUTABLE]
    assert plan['immutable_target'] == IMMUTABLE


@pytest.mark.parametrize('revision,image_id', [
    ('short', IMAGE),
    ('g' * 40, IMAGE),
    (REVISION, 'sha256:' + 'c' * 63),
    (REVISION, 'not-a-digest'),
])
def test_invalid_revision_or_image_id_fails(revision, image_id):
    with pytest.raises(ValueError):
        publication.publication_plan(revision, image_id)


@pytest.mark.parametrize('change', [None, 'id', 'revision', 'push', 'remote', 'immutable_conflict', 'reuse'])
def test_publish_checks_identity_and_cleans_local_tag(change):
    run = _mock_run_factory(change)
    plan = publication.publication_plan(REVISION, IMAGE)
    if change in ('id', 'revision', 'push', 'remote', 'immutable_conflict'):
        with pytest.raises((ValueError, RuntimeError)):
            publication.publish(plan, run)
        return
    publication.publish(plan, run)
    if change in ('id', 'revision'):
        assert len(run.calls) == 1
    elif change == 'reuse':
        assert not any(args[1] == 'tag' and args[-1] == IMMUTABLE for args in run.calls)
        assert any(args[1] == 'pull' and args[-1] == IMMUTABLE for args in run.calls)
    else:
        immutable_pull_idx = next(i for i, args in enumerate(run.calls) if args[1] == 'pull' and args[-1] == IMMUTABLE)
        latest_tag_idx = next(i for i, args in enumerate(run.calls) if args[1] == 'tag' and args[-1] == LATEST)
        assert immutable_pull_idx < latest_tag_idx
        assert run.calls[latest_tag_idx] == ['docker', 'tag', IMAGE, LATEST]


def test_immutable_conflict_aborts_before_latest_push():
    run = _mock_run_factory('immutable_conflict')
    plan = publication.publication_plan(REVISION, IMAGE)
    with pytest.raises(ValueError, match='different image'):
        publication.publish(plan, run)
    assert not any(args[1] == 'push' for args in run.calls)
    assert not any(args[1] == 'tag' and args[-1] == LATEST for args in run.calls)


def test_transient_immutable_lookup_aborts_without_pushing():
    run = _mock_run_factory('immutable_transient')
    plan = publication.publication_plan(REVISION, IMAGE)
    with pytest.raises(RuntimeError, match='failed closed'):
        publication.publish(plan, run)
    assert not any(args[1] == 'push' for args in run.calls)
    assert not any(args[1] == 'tag' for args in run.calls)


@pytest.mark.parametrize('stderr', [
    'Error response from daemon: manifest unknown: manifest unknown',
    'name unknown: ghcr.io/hyperme-sh/controlplane-identity/runtime:sha-' + REVISION,
])
def test_absent_immutable_tag_allows_publish(stderr):
    calls = []
    def run(args, **kwargs):
        calls.append(args)
        if args[1:3] == ['image', 'inspect']:
            return SimpleNamespace(stdout=json.dumps([{'Id': IMAGE,
                'Config': {'Labels': {'org.opencontainers.image.revision': REVISION}}}]))
        if args[1] == 'pull' and args[-1] == IMMUTABLE:
            return SimpleNamespace(returncode=1, stderr=stderr, stdout='')
        if args[1] in ('tag', 'push', 'pull'):
            return SimpleNamespace(returncode=0, stderr='', stdout='')
        if kwargs.get('check'):
            raise RuntimeError('command failed')
        return SimpleNamespace(returncode=0)
    plan = publication.publication_plan(REVISION, IMAGE)
    publication.publish(plan, run)
    assert any(args[1] == 'push' and args[-1] == LATEST for args in calls)
    assert any(args[1] == 'push' and args[-1] == IMMUTABLE for args in calls)


def test_pull_tag_absent_recognizes_manifest_unknown():
    absent = SimpleNamespace(returncode=1, stderr='manifest unknown', stdout='')
    present = SimpleNamespace(returncode=1, stderr='context deadline exceeded', stdout='')
    assert publication._pull_tag_absent(absent)
    assert not publication._pull_tag_absent(present)


def test_active_publication_is_main_only_with_latest_and_sha_tags():
    root = Path(__file__).resolve().parents[1]
    workflow = (root / '.github/workflows/ghcr-test.yml').read_text()
    triggers = workflow.split('\non:\n', 1)[1].split('\npermissions:', 1)[0]
    assert triggers == '  push:\n    branches: [main]'
    assert "github.ref == 'refs/heads/main'" in workflow
    assert 'publish_container.py --revision "$GITHUB_SHA" --image-id "$image_id" --publish' in workflow
    assert '--channel test' not in workflow
    assert '--channel release' not in workflow
    assert "|| 'ubuntu-24.04'" in workflow
    assert 'cancel-in-progress: false' in workflow
    assert workflow.index('bash scripts/check-container.sh') < workflow.index('docker login')
    assert 'upload-artifact' not in workflow


def test_stale_main_lookup_uses_scoped_authentication():
    root = Path(__file__).resolve().parents[1]
    workflow = (root / '.github/workflows/ghcr-test.yml').read_text()
    assert 'git ls-remote' not in workflow
    assert 'https://api.github.com/repos/hyperme-sh/controlplane-identity/git/ref/heads/main' in workflow
    assert "'Authorization': 'Bearer ' + os.environ['GHCR_TOKEN']" in workflow
    assert 'build_opener(NoRedirects())' in workflow
    assert '"$current" != "$GITHUB_SHA"' in workflow