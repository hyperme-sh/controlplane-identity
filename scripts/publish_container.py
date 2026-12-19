"""Publish a previously qualified image; authentication is supplied only by CI."""
import argparse
import json
import re
import subprocess

REGISTRY_IMAGE = 'ghcr.io/hyperme-sh/controlplane-identity/runtime'
IMMUTABLE_PREFIX = 'sha-'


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


def _remote_matches(image_id, target, run):
    pull = run(['docker', 'pull', target], capture_output=True, text=True)
    if pull.returncode != 0:
        return False
    try:
        remote = _inspect_local(target, run)
    finally:
        run(['docker', 'image', 'rm', target], check=False)
    if remote['Id'] != image_id:
        raise ValueError('Immutable tag already points to a different image')
    return True


def publish(plan, run=subprocess.run):
    inspected = _inspect_local(plan['image_id'], run)
    if (inspected['Id'] != plan['image_id'] or
            inspected['Config'].get('Labels', {}).get('org.opencontainers.image.revision') != plan['revision']):
        raise ValueError('Qualified image identity or revision changed')
    for target in plan['targets']:
        try:
            if target == plan['immutable_target'] and _remote_matches(plan['image_id'], target, run):
                remote = _inspect_local(plan['image_id'], run)
                print(json.dumps({'reused': target, 'image_id': remote['Id'],
                                  'registry_digests': remote.get('RepoDigests', []),
                                  'revision': plan['revision']}))
                continue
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