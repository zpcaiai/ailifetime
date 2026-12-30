"""Read-only GitHub approval transport and base-owned full-gate controller."""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

_spec = importlib.util.spec_from_file_location('base_human_approval_contract',
                                             Path(__file__).with_name('human_approval.py'))
human = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(human)
BRANCH = 'governance-human-approvals'
REPO = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}\Z')
API_PATH = re.compile(r'(?:pulls/[1-9][0-9]*|commits/[0-9a-f]{40}/pulls\?per_page=100|'
                      r'git/ref/heads/governance-human-approvals|'
                      r'contents/approvals/pr-[1-9][0-9]*/[0-9a-f]{40}\.json(?:\.sig)?\?ref=[0-9a-f]{40})\Z')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('GITHUB_API_REDIRECT_REFUSED')


class GitHub:
    def __init__(self, repository: str, token: str):
        if not isinstance(repository, str) or not REPO.fullmatch(repository):
            raise ValueError('EXACT_GITHUB_REPOSITORY_REQUIRED')
        self.repository, self.token = repository, token

    def get(self, path: str, *, missing: bool = False):
        if not isinstance(path, str) or not API_PATH.fullmatch(path):
            raise ValueError('FIXED_READ_ONLY_GITHUB_ENDPOINT_REQUIRED')
        if not self.token:
            raise ValueError('READ_ONLY_GITHUB_TOKEN_UNAVAILABLE')
        url = 'https://api.github.com/repos/' + self.repository + '/' + path
        request = urllib.request.Request(url, headers={
            'Authorization': 'Bearer ' + self.token, 'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'elmos-governance-human-admission'})
        try:
            with urllib.request.build_opener(NoRedirect()).open(request, timeout=20) as response:
                if response.status != 200 or response.geturl() != url:
                    raise ValueError('EXACT_GITHUB_RESPONSE_REQUIRED')
                if 'rel="next"' in response.headers.get('Link', ''):
                    raise ValueError('BOUNDED_GITHUB_RESPONSE_AMBIGUOUS')
                raw = response.read(2 * 1024 * 1024 + 1)
                if len(raw) > 2 * 1024 * 1024:
                    raise ValueError('GITHUB_RESPONSE_BYTE_BUDGET')
                # The commit association endpoint is an array; all others are objects.
                return json.loads(raw, object_pairs_hook=_unique_pairs)
        except urllib.error.HTTPError as error:
            if missing and error.code == 404:
                return None
            raise ValueError('GITHUB_API_HTTP_' + str(error.code)) from None
        except urllib.error.URLError:
            raise ValueError('GITHUB_API_TLS_OR_TRANSPORT_UNAVAILABLE') from None


def _unique_pairs(items):
    value = {}
    for key, item in items:
        if key in value:
            raise ValueError('DUPLICATE_GITHUB_JSON_KEY')
        value[key] = item
    return value


def _pr_identity(repository: str, number: int, value: dict) -> None:
    try:
        if (type(number) is not int or not 0 < number < 2**31 or value['number'] != number
                or type(value['number']) is not int or value['base']['ref'] != 'main'
                or value['base']['repo']['full_name'] != repository
                or value['head']['repo']['full_name'] != repository
                or not human.SHA.fullmatch(value['base']['sha'])
                or not human.SHA.fullmatch(value['head']['sha'])):
            raise ValueError('EXACT_SAME_REPOSITORY_MAIN_PR_REQUIRED')
    except (KeyError, TypeError):
        raise ValueError('EXACT_PR_API_RECORD_REQUIRED') from None


def pr_context(repository: str, number: int, event_pr: dict, live_pr: dict) -> dict:
    _pr_identity(repository, number, event_pr)
    _pr_identity(repository, number, live_pr)
    if (live_pr.get('state') != 'open'
            or any(event_pr[side]['sha'] != live_pr[side]['sha'] for side in ('head', 'base'))):
        raise ValueError('STALE_OR_CLOSED_PR_EVENT')
    return {'repository': repository, 'pr': number, 'head': event_pr['head']['sha'],
            'base': event_pr['base']['sha'], 'candidate': event_pr['head']['sha'], 'mode': 'pr'}


def merge_context(repository: str, before: str, after: str, records: list) -> dict:
    if (not human.SHA.fullmatch(before) or not human.SHA.fullmatch(after)
            or not isinstance(records, list) or len(records) > 100):
        raise ValueError('EXACT_MAIN_PUSH_REQUIRED')
    matches = [v for v in records if isinstance(v, dict)
               and v.get('merge_commit_sha') == after and v.get('merged_at')]
    if len(matches) != 1:
        raise ValueError('ONE_ACTUAL_MERGED_PR_REQUIRED')
    value = matches[0]
    _pr_identity(repository, value['number'], value)
    if value.get('state') != 'closed':
        raise ValueError('MERGED_PR_MUST_BE_CLOSED')
    return {'repository': repository, 'pr': value['number'], 'head': value['head']['sha'],
            'base': before, 'candidate': after, 'mode': 'merge'}


def validate_event(name: str, ref: str, repository: str, event: dict) -> None:
    if not REPO.fullmatch(repository) or event.get('repository', {}).get('full_name') != repository:
        raise ValueError('SERVER_REPOSITORY_EVENT_REQUIRED')
    if name not in {'pull_request', 'pull_request_target', 'push', 'workflow_dispatch'}:
        raise ValueError('EVENT_NOT_SUPPORTED')
    if name in {'push', 'workflow_dispatch'} and ref != 'refs/heads/main':
        raise ValueError('MAIN_ONLY_PUSH_OR_MANUAL_DISPATCH')


def decode_blob(value: dict, path: str, maximum: int) -> bytes:
    try:
        if (value['type'] != 'file' or value['path'] != path or value['encoding'] != 'base64'
                or type(value['size']) is not int or not 0 < value['size'] <= maximum
                or not isinstance(value['content'], str)
                or len(value['content']) > 2 * maximum + 1024):
            raise ValueError('EXACT_REGULAR_APPROVAL_BLOB_REQUIRED')
        raw = base64.b64decode(''.join(value['content'].split()), validate=True)
        # SHA-1 here is Git's object identifier, never signature authentication.
        git_blob = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw,
                               usedforsecurity=False).hexdigest()
        if len(raw) != value['size'] or value['sha'] != git_blob:
            raise ValueError('GITHUB_BLOB_BYTES_MISMATCH')
        return raw
    except (KeyError, TypeError):
        raise ValueError('APPROVAL_CONTENTS_RECORD_REQUIRED') from None


def approval_bundle(client: GitHub, context: dict) -> dict | None:
    branch = client.get('git/ref/heads/' + BRANCH, missing=True)
    if branch is None:
        return None
    if (branch.get('ref') != 'refs/heads/' + BRANCH
            or branch.get('object', {}).get('type') != 'commit'
            or not human.SHA.fullmatch(branch.get('object', {}).get('sha', ''))):
        raise ValueError('FIXED_APPROVAL_BRANCH_COMMIT_REQUIRED')
    revision = branch['object']['sha']
    path = 'approvals/pr-' + str(context['pr']) + '/' + context['head'] + '.json'
    value = client.get('contents/' + path + '?ref=' + revision, missing=True)
    if value is None:
        return None
    signature = client.get('contents/' + path + '.sig?ref=' + revision)
    return {'context': context, 'approval': decode_blob(value, path, 65536),
            'signature': decode_blob(signature, path + '.sig', 8192), 'approval_commit': revision}


def execute(candidate: Path, trusted: Path, bundle: dict | None, *, context: dict | None = None) -> dict:
    context = context if context is not None else bundle['context'] if bundle else None
    if context is not None:
        human.validate_context(candidate, trusted, context)
    observed = (human.git(candidate, 'rev-parse', 'HEAD'), human.git(trusted, 'rev-parse', 'HEAD'))
    if any(human.git(root, 'status', '--porcelain', '--untracked-files=all') for root in (candidate, trusted)):
        raise ValueError('CLEAN_CI_SOURCE_REQUIRED')
    command = [sys.executable, str(trusted / human.CHECKER), 'all',
               '--candidate', str(candidate), '--trusted', str(trusted)]
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
    with tempfile.TemporaryDirectory(prefix='elmos-governance-transport-') as directory:
        root = Path(directory).resolve()
        if bundle is not None:
            context_path, approval, signature = root / 'context.json', root / 'approval.json', root / 'approval.sig'
            context_path.write_bytes(human.canonical(bundle['context']))
            approval.write_bytes(bundle['approval'])
            signature.write_bytes(bundle['signature'])
            command += ['--human-context', str(context_path), '--human-approval', str(approval),
                        '--human-signature', str(signature)]
        process = subprocess.Popen(command, env=env, start_new_session=True)
        try:
            exit_code = process.wait(timeout=900)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            raise ValueError('OWNED_GOVERNANCE_GATE_TIMEOUT') from None
        group_absent = False
        for _ in range(50):
            try:
                os.killpg(process.pid, 0)
            except ProcessLookupError:
                group_absent = True
                break
            except PermissionError:
                raise ValueError('OWNED_GOVERNANCE_GROUP_ABSENCE_UNKNOWN') from None
            time.sleep(0.01)
        if not group_absent:
            raise ValueError('OWNED_GOVERNANCE_GROUP_NOT_ABSENT')
    after = (human.git(candidate, 'rev-parse', 'HEAD'), human.git(trusted, 'rev-parse', 'HEAD'))
    if after != observed or any(human.git(root, 'status', '--porcelain', '--untracked-files=all')
                                for root in (candidate, trusted)):
        raise ValueError('CI_SOURCE_CHANGED_DURING_VERIFICATION')
    return {'gate_command': command, 'gate_pid': process.pid, 'exit_code': exit_code,
            'observed_candidate_sha': observed[0], 'observed_base_sha': observed[1],
            'validated_context': dict(context) if context is not None else None,
            'gate_group_absent': group_absent,
            'approval_commit': bundle['approval_commit'] if bundle else None,
            'human_approval': 'VERIFIED_BY_BASE_GATE' if bundle and exit_code == 0 else 'NOT_ESTABLISHED'}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--trusted', type=Path, required=True)
    args = parser.parse_args()
    event = human.parse_json(human.read_regular(Path(os.environ['GITHUB_EVENT_PATH']), 2 * 1024 * 1024))
    name, ref, repository = (os.environ[k] for k in ('GITHUB_EVENT_NAME', 'GITHUB_REF', 'GITHUB_REPOSITORY'))
    validate_event(name, ref, repository, event)
    candidate, trusted = args.candidate.resolve(), args.trusted.resolve()
    client = GitHub(repository, os.environ.get('GITHUB_TOKEN', ''))
    bundle = None
    context = None
    if name in {'pull_request', 'pull_request_target'}:
        number = event['number']
        if type(number) is not int or not 0 < number < 2**31:
            raise ValueError('EXACT_EVENT_PR_REQUIRED')
        context = pr_context(repository, number, event['pull_request'], client.get('pulls/' + str(number)))
        human.validate_context(candidate, trusted, context)
        bundle = approval_bundle(client, context)
    elif name == 'push':
        before, after = event['before'], event['after']
        if not human.SHA.fullmatch(after) or not human.SHA.fullmatch(before):
            raise ValueError('EXACT_PUSH_SHA_REQUIRED')
        if (human.git(candidate, 'rev-parse', 'HEAD') != after
                or human.git(trusted, 'rev-parse', 'HEAD') != before):
            raise ValueError('PUSH_CHECKOUT_SHA_MISMATCH')
        # Only protected transitions need a merged-PR grant. Ordinary pushes retain the original gate.
        if human.manifest(candidate) != human.manifest(trusted):
            context = merge_context(repository, before, after,
                                    client.get('commits/' + after + '/pulls?per_page=100'))
            human.validate_context(candidate, trusted, context)
            bundle = approval_bundle(client, context)
    else:
        expected = os.environ['GITHUB_SHA']
        if (not human.SHA.fullmatch(expected) or human.git(candidate, 'rev-parse', 'HEAD') != expected
                or human.git(trusted, 'rev-parse', 'HEAD') != expected):
            raise ValueError('MANUAL_MAIN_CHECKOUT_SHA_MISMATCH')
    receipt = execute(candidate, trusted, bundle, context=context)
    print(json.dumps(receipt, sort_keys=True))
    return receipt['exit_code']


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, KeyError, TypeError) as error:
        print('GOVERNANCE-FAIL: human transport: ' + str(error), file=sys.stderr)
        raise SystemExit(1) from None
