"""Base-owned SSH Ed25519 digest admission. No signer, key issuer or bootstrap authority."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import struct
import subprocess
import tempfile
import time

MANIFEST = 'certification/governance-manifest.json'
ANCHOR = 'certification/governance-human-allowed-signers'
CHECKER = 'scripts/agent_governance/check_governance.py'
NAMESPACE = 'elmos-governance-digest-v1'
ALLOWED_CHANGES = frozenset((CHECKER, '.github/workflows/agent-governance.yml',
                             'scripts/agent_governance/human_approval.py',
                             'scripts/agent_governance/maintenance_ci.py'))
SHA = re.compile(r'[0-9a-f]{40}\Z')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}\Z')
REPOSITORY = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z')
ISSUER = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}\Z')


def canonical(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode()


def read_regular(path: Path, maximum: int = 65536) -> bytes:
    try:
        if path.resolve(strict=True) != path.absolute():
            raise ValueError('REGULAR_NO_SYMLINK_PATH_REQUIRED')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size > maximum:
                raise ValueError('BOUNDED_REGULAR_FILE_REQUIRED')
            data = stream.read(maximum + 1)
            after = os.fstat(stream.fileno())
        identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if (len(data) != before.st_size or identity(before) != identity(after)
                or identity(after) != identity(path.lstat())):
            raise ValueError('FILE_CHANGED_DURING_READ')
        return data
    except OSError as error:
        raise ValueError('REGULAR_FILE_UNAVAILABLE:' + str(path)) from error


def parse_json(data: bytes) -> dict:
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError('DUPLICATE_JSON_KEY')
            value[key] = item
        return value
    value = json.loads(data, object_pairs_hook=pairs)
    if not isinstance(value, dict):
        raise ValueError('JSON_OBJECT_REQUIRED')
    return value


def digest(path: Path) -> str:
    return 'sha256:' + hashlib.sha256(read_regular(path, 2 * 1024 * 1024)).hexdigest()


def manifest(root: Path) -> dict:
    value = parse_json(read_regular(root / MANIFEST, 512 * 1024))
    if (set(value) != {'schema', 'pinned'} or type(value['schema']) is not int
            or value['schema'] != 1 or not isinstance(value['pinned'], dict)
            or not 1 <= len(value['pinned']) <= 1024):
        raise ValueError('EXACT_MANIFEST_SCHEMA_REQUIRED')
    for path, pin in value['pinned'].items():
        relative = PurePosixPath(path)
        if (not path or relative.is_absolute() or str(relative) != path
                or '..' in relative.parts or '\\' in path
                or not isinstance(pin, str) or not DIGEST.fullmatch(pin)):
            raise ValueError('EXACT_MANIFEST_PIN_REQUIRED')
    return value


def git(root: Path, *arguments: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env['GIT_OPTIONAL_LOCKS'] = '0'
    result = subprocess.run(['/usr/bin/git', '-C', str(root), *arguments], env=env,
                            capture_output=True, text=True, timeout=10, check=False)
    if result.returncode or len(result.stdout) > 262144:
        raise ValueError('GIT_IDENTITY_UNAVAILABLE')
    return result.stdout.strip()


def validate_context(candidate: Path, trusted: Path, context: dict) -> None:
    if set(context) != {'repository', 'pr', 'head', 'base', 'candidate', 'mode'}:
        raise ValueError('EXACT_CONTEXT_REQUIRED')
    if (not isinstance(context['repository'], str) or len(context['repository']) > 200
            or not REPOSITORY.fullmatch(context['repository'])
            or type(context['pr']) is not int or not 0 < context['pr'] < 2**31
            or any(not isinstance(context[k], str) or not SHA.fullmatch(context[k])
                   for k in ('head', 'base', 'candidate'))):
        raise ValueError('EXACT_REPOSITORY_PR_SHA_REQUIRED')
    for root in (candidate, trusted):
        if root.absolute() != root.resolve(strict=True) or git(root, 'rev-parse', '--show-toplevel') != str(root):
            raise ValueError('EXACT_GIT_ROOT_REQUIRED')
        if git(root, 'status', '--porcelain', '--untracked-files=all'):
            raise ValueError('CLEAN_COMMITTED_SOURCE_REQUIRED')
    if git(candidate, 'rev-parse', 'HEAD') != context['candidate'] or git(trusted, 'rev-parse', 'HEAD') != context['base']:
        raise ValueError('ACTUAL_GIT_SHA_MISMATCH')
    if context['mode'] == 'pr':
        if context['candidate'] != context['head']:
            raise ValueError('EXACT_PR_HEAD_REQUIRED')
    elif context['mode'] == 'merge':
        parents = git(candidate, 'show', '-s', '--format=%P', 'HEAD').split()
        if (parents != [context['base'], context['head']]
                or git(candidate, 'rev-parse', 'HEAD^{tree}')
                != git(candidate, 'rev-parse', context['head'] + '^{tree}')):
            raise ValueError('APPROVED_NORMAL_MERGE_PARENT_AND_TREE_REQUIRED')
    else:
        raise ValueError('UNKNOWN_TRANSITION_MODE')


def transition(candidate: Path, trusted: Path) -> tuple[dict, dict]:
    old, new = manifest(trusted), manifest(candidate)
    changes = {}
    for path in sorted(set(old['pinned']) | set(new['pinned'])):
        before, after = old['pinned'].get(path), new['pinned'].get(path)
        if before != after:
            if path not in ALLOWED_CHANGES or after is None:
                raise ValueError('TRANSITION_PATH_NOT_AUTHORIZABLE:' + path)
            if before is not None and digest(trusted / path) != before:
                raise ValueError('TRUSTED_PREIMAGE_MISMATCH:' + path)
            if before is None and (trusted / path).exists():
                raise ValueError('UNPINNED_EXISTING_TRUSTED_FILE:' + path)
            changes[path] = {'old': before, 'new': after}
        if after is None or digest(candidate / path) != after:
            raise ValueError('CANDIDATE_POSTIMAGE_MISMATCH:' + path)
    if not 1 <= len(changes) <= len(ALLOWED_CHANGES):
        raise ValueError('EXPLICIT_NONEMPTY_TRANSITION_REQUIRED')
    return changes, new


def prepare(candidate: Path, trusted: Path, context: dict, issuer: str,
            *, now: int | None = None, ttl: int = 3600) -> dict:
    validate_context(candidate, trusted, context)
    if (not isinstance(issuer, str) or not ISSUER.fullmatch(issuer)
            or type(ttl) is not int or not 0 < ttl <= 86400):
        raise ValueError('ISSUER_AND_BOUNDED_TTL_REQUIRED')
    changes, _ = transition(candidate, trusted)
    issued = int(time.time()) if now is None else now
    return {'schema': 1, 'purpose': NAMESPACE, 'repository': context['repository'],
            'pr': context['pr'], 'head': context['head'], 'base': context['base'],
            'issuer': issuer, 'issued_at': issued, 'expires_at': issued + ttl,
            'nonce': secrets.token_hex(16), 'changes': changes}


def validate_anchor(data: bytes, issuer: str) -> None:
    principals = set()
    for line in data.decode('ascii').splitlines():
        if not line.strip() or line.startswith('#'):
            continue
        fields = line.split()
        if (not 3 <= len(fields) <= 4 or not ISSUER.fullmatch(fields[0])
                or fields[0] in principals or fields[1] != 'ssh-ed25519'):
            raise ValueError('EXPLICIT_ED25519_PRINCIPALS_REQUIRED')
        raw = base64.b64decode(fields[2], validate=True)
        if (len(raw) != 51 or raw[:4] != struct.pack('>I', 11)
                or raw[4:15] != b'ssh-ed25519' or raw[15:19] != struct.pack('>I', 32)):
            raise ValueError('ED25519_PUBLIC_KEY_REQUIRED')
        principals.add(fields[0])
    if issuer not in principals or len(principals) > 16:
        raise ValueError('TRUSTED_HUMAN_ISSUER_REQUIRED')


def verify(candidate: Path, trusted: Path, context: dict, approval: Path,
           signature: Path, *, now: int | None = None) -> dict:
    validate_context(candidate, trusted, context)
    raw = read_regular(approval)
    value = parse_json(raw)
    fields = {'schema', 'purpose', 'repository', 'pr', 'head', 'base', 'issuer',
              'issued_at', 'expires_at', 'nonce', 'changes'}
    if set(value) != fields or raw != canonical(value):
        raise ValueError('EXACT_CANONICAL_APPROVAL_REQUIRED')
    if (type(value['schema']) is not int or value['schema'] != 1
            or value['purpose'] != NAMESPACE or type(value['pr']) is not int
            or any(value[k] != context[k] for k in ('repository', 'pr', 'head', 'base'))
            or not isinstance(value['issuer'], str) or not ISSUER.fullmatch(value['issuer'])
            or not isinstance(value['nonce'], str) or not re.fullmatch('[0-9a-f]{32}', value['nonce'])):
        raise ValueError('APPROVAL_BINDING_MISMATCH')
    current = int(time.time()) if now is None else now
    issued, expiry = value['issued_at'], value['expires_at']
    if (type(issued) is not int or type(expiry) is not int or issued <= 0
            or not issued <= current < expiry or not 0 < expiry - issued <= 86400):
        raise ValueError('APPROVAL_EXPIRED_OR_INVALID_TIME')
    changes, expected_manifest = transition(candidate, trusted)
    if value['changes'] != changes:
        raise ValueError('EXACT_OLD_NEW_PIN_MAP_REQUIRED')
    anchor = read_regular(trusted / ANCHOR)
    if manifest(trusted)['pinned'].get(ANCHOR) != 'sha256:' + hashlib.sha256(anchor).hexdigest():
        raise ValueError('INDEPENDENT_PINNED_TRUST_ANCHOR_REQUIRED')
    validate_anchor(anchor, value['issuer'])
    sig = read_regular(signature, 8192)
    with tempfile.TemporaryDirectory(prefix='elmos-human-verification-') as directory:
        root = Path(directory)
        signers, sigfile = root / 'allowed_signers', root / 'approval.sig'
        signers.write_bytes(anchor)
        sigfile.write_bytes(sig)
        env = {'PATH': '/usr/bin:/bin', 'LANG': 'C'}
        process = subprocess.Popen(['/usr/bin/ssh-keygen', '-Y', 'verify', '-f', str(signers),
                                    '-I', value['issuer'], '-n', NAMESPACE, '-s', str(sigfile)],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env=env)
        try:
            stdout, stderr = process.communicate(raw, timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise ValueError('SIGNATURE_VERIFICATION_TIMEOUT') from None
        if process.returncode != 0 or len(stdout) + len(stderr) > 16384:
            raise ValueError('INDEPENDENT_HUMAN_SIGNATURE_REQUIRED')
    return {'manifest': expected_manifest, 'issuer': value['issuer'],
            'signature_pid': process.pid, 'approval_sha256': hashlib.sha256(raw).hexdigest(),
            'signature_sha256': hashlib.sha256(sig).hexdigest(),
            'anchor_sha256': hashlib.sha256(anchor).hexdigest()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['prepare'])
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--trusted', type=Path, required=True)
    parser.add_argument('--repository', required=True)
    parser.add_argument('--pr', type=int, required=True)
    parser.add_argument('--head', required=True)
    parser.add_argument('--base', required=True)
    parser.add_argument('--issuer', required=True)
    parser.add_argument('--ttl', type=int, default=3600)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate, trusted = args.candidate.resolve(), args.trusted.resolve()
    output = args.output.absolute()
    if (output.parent.resolve() != output.parent or output.is_relative_to(candidate)
            or output.is_relative_to(trusted)):
        raise ValueError('UNSIGNED_REQUEST_REQUIRES_FRESH_EXTERNAL_OUTPUT')
    context = {'repository': args.repository, 'pr': args.pr, 'head': args.head,
               'base': args.base, 'candidate': args.head, 'mode': 'pr'}
    value = prepare(candidate, trusted, context, args.issuer, ttl=args.ttl)
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(canonical(value))
    print(json.dumps({'unsigned_request': str(output), 'signature': 'NOT_CREATED',
                      'human_acceptance': 'NOT_ESTABLISHED'}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
