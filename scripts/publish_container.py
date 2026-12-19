"""Publish a previously qualified image; authentication is supplied only by CI."""
import argparse
import json
import re
import subprocess

REGISTRY_IMAGE = 'ghcr.io/hyperme-sh/controlplane-identity/runtime'
IMMUTABLE_PREFIX = 'sha-'
_TAG_ABSENT = re.compile(
    r'manifest\s+unknown|name\s+unknown|(?:tag|manifest).{0,40}not\s+found',
    re.IGNORECASE,
)


def publication_plan(revision, image_id):
    if not re.fullmatch(r'[0-9a-f]{40}', revision):
        raise ValueError('Expected full qualified source revision')
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id):
        raise ValueError('Expected qualified local image ID')
    immutable = IMMUTABLE_PREFIX + revision
    targets = [REGISTRY_IMAGE + ':latest', REGISTRY_IMAGE + ':' + immutable]
    return {'image_id': image_id, 'revision': revision, 'targets': targets,
            'immutable_target': REGISTRY_IMAGE + ':' + immutable}


def _inspect_local(image_ref, run):
    result = run(['docker', 'image', 'inspect', image_ref],
                 check=True, capture_output=True, text=True)
    inspected, = json.loads(result.stdout)
    return inspected


def _pull_tag_absent(pull_result):
    if pull_result.returncode == 0:
        return False
    stderr = getattr(pull_result, 'stderr', None) or ''
    stdout = getattr(pull_result, 'stdout', None) or ''
    text = stderr + '\n' + stdout
    return _TAG_ABSENT.search(text) is not None


def _immutable_remote_state(image_id, target, run):
    """Reuse existing immutable tag, allow publish when absent, fail closed otherwise."""
    pull = run(['docker', 'pull', target], capture_output=True, text=True)
    if pull.returncode == 0:
        try:
            remote = _inspect_local(target, run)
        finally:
            run(['docker', 'image', 'rm', target], check=False)
        if remote['Id'] != image_id:
            raise ValueError('Immutable tag already points to a different image')
        return 'reuse'
    if _pull_tag_absent(pull):
        return 'publish'
    stderr = getattr(pull, 'stderr', None) or ''
    stdout = getattr(pull, 'stdout', None) or ''
    detail = (stderr or stdout or f'docker pull exited {pull.returncode}').strip()
    raise RuntimeError(f'Immutable tag lookup failed closed: {detail}')


def _publish_target(plan, target, run):
    try:
        run(['docker', 'tag', plan['image_id'], target], check=True)
        run(['docker', 'push', target], check=True)
        run(['docker', 'pull', target], check=True)
        published = _inspect_local(target, run)
        if published['Id'] != plan['image_id']:
            raise ValueError('Published tag differs from qualified image')
        print(json.dumps({'published': target, 'image_id': published['Id'],
                          'registry_digests': published.get('RepoDigests', []),
                          'revision': plan['revision']}))
    finally:
        run(['docker', 'image', 'rm', target], check=False)


def publish(plan, run=subprocess.run):
    inspected = _inspect_local(plan['image_id'], run)
    if (inspected['Id'] != plan['image_id'] or
            inspected['Config'].get('Labels', {}).get('org.opencontainers.image.revision') != plan['revision']):
        raise ValueError('Qualified image identity or revision changed')
    immutable_state = _immutable_remote_state(plan['image_id'], plan['immutable_target'], run)
    for target in plan['targets']:
        if target == plan['immutable_target']:
            if immutable_state == 'reuse':
                remote = _inspect_local(plan['image_id'], run)
                print(json.dumps({'reused': target, 'image_id': remote['Id'],
                                  'registry_digests': remote.get('RepoDigests', []),
                                  'revision': plan['revision']}))
                continue
        _publish_target(plan, target, run)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--revision', required=True)
    parser.add_argument('--image-id', required=True)
    parser.add_argument('--publish', action='store_true')
    args = parser.parse_args()
    plan = publication_plan(args.revision, args.image_id)
    print(json.dumps(plan, indent=2))
    if args.publish:
        publish(plan)