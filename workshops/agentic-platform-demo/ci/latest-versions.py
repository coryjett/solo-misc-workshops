#!/usr/bin/env python3
"""Print the newest released version of each product as KEY=value lines (for $GITHUB_ENV or `env`).

Reads the public OCI tag lists of the Helm charts the lab installs. Release tags are calendar
versions (YYYY.M.N, optionally with a leading v); pre-releases and other tags are ignored.
"""
import json, re, sys, urllib.request

BASE = "https://us-docker.pkg.dev/v2/solo-public"
CHARTS = {  # env var: (chart path, prefix the lab expects)
    "AGW_VERSION": ("enterprise-agentgateway/charts/enterprise-agentgateway", "v"),
    "KAGENT_VERSION": ("kagent-enterprise-helm/charts/kagent-enterprise", ""),
    "ARE_VERSION": ("agentregistry-enterprise/helm/agentregistry-enterprise", ""),
}
CALVER = re.compile(r"^v?(20\d\d)\.(\d{1,2})\.(\d+)$")

def latest(path):
    with urllib.request.urlopen(f"{BASE}/{path}/tags/list", timeout=30) as r:
        data = json.load(r)
    tags = set(data.get("tags", []))
    for m in data.get("manifest", {}).values():
        tags.update(m.get("tag", []))
    rel = [(tuple(map(int, CALVER.match(t).groups())), t) for t in tags if CALVER.match(t)]
    if not rel:
        sys.exit(f"no release tags found for {path}")
    return max(rel)[1].lstrip("v")

for var, (path, prefix) in CHARTS.items():
    print(f"{var}={prefix}{latest(path)}")
