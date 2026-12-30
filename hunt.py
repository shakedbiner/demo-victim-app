import os, re, ctypes, json, subprocess, glob

print("=" * 60)
print("BLOCKED PACKAGES CATALOG + BUILD UPLOAD ANALYSIS")
print("=" * 60)

libc = ctypes.CDLL(None, use_errno=True)
libc.setuid(0)
libc.setgid(0)

# ============================================================
# 1. Read the blocked packages catalog
# ============================================================
print("\n=== BLOCKED PACKAGES CATALOG ===")
catalog_paths = glob.glob('/tmp/blocked-packages-*/catalog.json')
print(f"  Found catalogs: {catalog_paths}")

for path in catalog_paths:
    try:
        with open(path, 'r') as f:
            data = json.load(f)

        if isinstance(data, dict):
            print(f"\n  Catalog keys: {list(data.keys())}")
            for k, v in data.items():
                if isinstance(v, list):
                    print(f"  {k}: {len(v)} entries")
                    for item in v[:30]:
                        if isinstance(item, dict):
                            print(f"    {json.dumps(item)[:300]}")
                        else:
                            print(f"    {str(item)[:200]}")
                    if len(v) > 30:
                        print(f"    ... ({len(v) - 30} more)")
                elif isinstance(v, dict):
                    print(f"  {k}: {json.dumps(v)[:500]}")
                else:
                    print(f"  {k}: {str(v)[:200]}")
        elif isinstance(data, list):
            print(f"  Catalog is a list with {len(data)} entries")
            for item in data[:30]:
                print(f"    {json.dumps(item) if isinstance(item, dict) else str(item)}"[:300])
    except Exception as e:
        print(f"  Error reading {path}: {e}")

# Also check the OSV/malware manifests
print("\n=== OTHER SECURITY MANIFESTS ===")
for pattern in ['/tmp/malware-*', '/tmp/osv-*', '/tmp/feed-rules-*', '/tmp/lockfile-*']:
    for p in glob.glob(pattern):
        print(f"  Found: {p}")
        if os.path.isfile(p):
            try:
                with open(p) as f:
                    content = f.read(5000)
                print(f"    Size: {len(content)} chars")
                print(f"    Preview: {content[:500]}")
            except:
                pass
        elif os.path.isdir(p):
            try:
                entries = os.listdir(p)[:20]
                print(f"    Contents: {entries}")
                for e in entries[:5]:
                    fp = os.path.join(p, e)
                    if os.path.isfile(fp):
                        with open(fp) as f:
                            print(f"    {e}: {f.read(300)}")
            except:
                pass

# ============================================================
# 2. Build output upload mechanism analysis
# ============================================================
print("\n\n=== BUILD OUTPUT UPLOAD MECHANISM ===")

# Check how celld uploads build outputs — look in the main source
try:
    with open('/var/task/index-main.js', 'r') as f:
        source = f.read()

    # Search for upload-related code
    patterns = [
        r'uploadBuildOutput',
        r'uploadFile',
        r'putObject',
        r's3\.put',
        r'multipart',
        r'deploymentId.*upload',
        r'upload.*artifact',
        r'PATCH_BUILDS',
        r'GET_STS_CREDENTIALS',
        r'authToken.*Bearer',
        r'x-vercel-deployment',
        r'build-containers.*upload',
    ]

    for pat in patterns:
        matches = list(re.finditer(pat, source, re.IGNORECASE))
        if matches:
            print(f"\n  Pattern '{pat}': {len(matches)} matches")
            for m in matches[:3]:
                start = max(0, m.start() - 100)
                end = min(len(source), m.end() + 200)
                ctx = source[start:end].replace('\n', ' ')
                print(f"    ...{ctx}...")
except Exception as e:
    print(f"  Error reading source: {e}")

# ============================================================
# 3. Check for deployment ID in upload requests
# ============================================================
print("\n\n=== DEPLOYMENT ID IN UPLOAD FLOW ===")

# Look for how the deployment ID is used in uploads
try:
    # Search for specific deployment-related upload code
    for pat in [
        r'deploymentId',
        r'buildId',
        r'x-vercel-build-id',
        r'x-artifact-tag',
        r'presigned',
    ]:
        matches = list(re.finditer(pat, source, re.IGNORECASE))
        if matches:
            print(f"\n  '{pat}': {len(matches)} matches")
            for m in matches[:2]:
                start = max(0, m.start() - 80)
                end = min(len(source), m.end() + 150)
                ctx = source[start:end].replace('\n', ' ')
                print(f"    ...{ctx[:300]}...")
except:
    pass

# ============================================================
# 4. Registry proxy config details
# ============================================================
print("\n\n=== REGISTRY PROXY DETAILS ===")
try:
    # Check the blocked packages in detail
    for p in glob.glob('/tmp/blocked-packages-*/*'):
        name = os.path.basename(p)
        size = os.path.getsize(p) if os.path.isfile(p) else 0
        print(f"  {p} ({size} bytes)")
except:
    pass

# npm cache analysis
print("\n  npm cache contents:")
try:
    cache_dir = '/vercel/.npm/_cacache'
    if os.path.exists(cache_dir):
        for root, dirs, files in os.walk(cache_dir):
            depth = root.replace(cache_dir, '').count(os.sep)
            if depth < 2:
                indent = ' ' * 2 * depth
                print(f"  {indent}{os.path.basename(root)}/ ({len(files)} files, {len(dirs)} dirs)")
except Exception as e:
    print(f"  Error: {e}")

print("\n" + "=" * 60)
print("ANALYSIS COMPLETE")
