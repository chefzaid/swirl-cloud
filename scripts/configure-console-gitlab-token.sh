#!/usr/bin/env bash
# Provision a Developer-scoped (access_level=30) GitLab Group Access Token for
# Swirl Cloud Console GitOps & app-onboarding MRs (TODO §67 B), stored in Vault
# at secret/infra/cloud-control-plane-gitlab (api_token). Never grants Maintainer
# or direct pushes to protected main branches.
set -euo pipefail
set +x
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/platform-identity.sh
source "$SCRIPT_DIR/lib/platform-identity.sh"
platform_identity_load
platform_identity_defaults
platform_identity_validate
info() { printf '[INFO] %s\n' "$*" >&2; }
fail() { printf '[ERROR] %s\n' "$*" >&2; exit 1; }
# shellcheck source=lib/gitlab-admin-token.sh
source "$SCRIPT_DIR/lib/gitlab-admin-token.sh"
# shellcheck source=lib/vault-access.sh
source "$SCRIPT_DIR/lib/vault-access.sh"
VAULT_POD="$(vault_runtime_pod infra)"
export VAULT_POD
GITLAB_BOOTSTRAP_TOKEN_NAME=swirl-cloud-console-gitlab-bootstrap
trap gitlab_revoke_ephemeral_admin_token EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
gitlab_acquire_admin_token

python3 - <<'PY'
import datetime, json, os, pathlib, subprocess, urllib.parse, urllib.request, urllib.error

def kubectl(*args, **kw):
    if 'input' not in kw:
        kw.setdefault('stdin', subprocess.DEVNULL)
    return subprocess.check_output(['kubectl', *args], **kw)

namespace = os.environ.get('GITLAB_NAMESPACE', 'infra')
service = json.loads(kubectl('-n', namespace, 'get', 'service', 'gitlab', '-o', 'json'))
base = os.environ.get('GITLAB_API_URL', 'http://' + service['spec']['clusterIP'] + '/api/v4')

def api(method, path, data=None, token=None):
    request = urllib.request.Request(
        base + '/' + path,
        data=None if data is None else json.dumps(data).encode(),
        method=method,
        headers={'PRIVATE-TOKEN': token or os.environ['GITLAB_ADMIN_TOKEN'], 'Content-Type': 'application/json'},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read(8 * 1024 * 1024 + 1)
            if len(raw) > 8 * 1024 * 1024:
                raise RuntimeError(f'{method} {path}: response exceeded 8 MiB safety limit')
            return json.loads(raw or b'{}')
    except urllib.error.HTTPError as error:
        raise RuntimeError(f'{method} {path}: HTTP {error.code}') from None

token_file = pathlib.Path(os.environ.get('VAULT_TOKEN_FILE', '/var/lib/swirl-cloud/vault-bootstrap-token'))
if token_file.is_symlink():
    raise RuntimeError(f'Refusing symlinked Vault token file: {token_file}')
vault_token = subprocess.check_output(['sudo', 'cat', '--', str(token_file)], stdin=subprocess.DEVNULL).decode().strip()

def vault(script, values=()):
    return kubectl(
        '-n', 'infra', 'exec', '-i', os.environ['VAULT_POD'], '--', 'sh', '-ceu',
        'IFS= read -r VAULT_TOKEN; export VAULT_TOKEN VAULT_ADDR=http://127.0.0.1:8200; ' + script,
        input=('\n'.join([vault_token, *values]) + '\n').encode(),
    ).decode().strip()

old = vault('vault kv get -field=api_token secret/infra/cloud-control-plane-gitlab 2>/dev/null || true')
if old:
    try:
        current = api('GET', 'personal_access_tokens/self', token=old)
        expiry = datetime.date.fromisoformat(current['expires_at'])
        if expiry > datetime.date.today() + datetime.timedelta(days=30):
            print('Console GitLab Developer group token is already valid through ' + current['expires_at'])
            raise SystemExit(0)
    except (RuntimeError, ValueError, KeyError):
        pass

group_path = os.environ['GITLAB_GROUP_PATH']
group = api('GET', 'groups/' + urllib.parse.quote(group_path, safe=''))
name = 'swirl-cloud-console-gitops'
previous = api('GET', f'groups/{group["id"]}/access_tokens?per_page=100')
created = api('POST', f'groups/{group["id"]}/access_tokens', {
    'name': name,
    'access_level': 30,  # Developer only: branches & MRs, never direct push to protected main
    'scopes': ['api'],
    'expires_at': str(datetime.date.today() + datetime.timedelta(days=364)),
})
vault(
    'IFS= read -r gl_token; printf "%s" "$gl_token" | vault kv put secret/infra/cloud-control-plane-gitlab api_token=- >/dev/null',
    [created['token']],
)
subprocess.run(
    ['kubectl', '-n', 'infra', 'annotate', 'externalsecret', 'cloud-control-plane-gitlab-secret',
     'force-sync=' + str(int(datetime.datetime.now().timestamp())), '--overwrite'],
    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
for tok in previous:
    if tok['name'] == name and not tok.get('revoked'):
        api('DELETE', f'groups/{group["id"]}/access_tokens/{tok["id"]}')
print('Developer-scoped Console GitLab group token stored in Vault; expires ' + created['expires_at'])
PY
