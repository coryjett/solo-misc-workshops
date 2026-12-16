#!/usr/bin/env python3
"""Content checks for the agentic platform demo: cards, links, syntax, generated pages.

Runs in seconds with no cluster. Exit code 1 lists every problem found.
  python3 ci/check-content.py            (from workshops/agentic-platform-demo)
Optional: CUSTOMER_NAMES="name1,name2" (kept in a CI secret, never in this public repo) fails the
check if any of those names appears in the demo folder.
"""
import os, re, subprocess, sys, py_compile, glob

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
problems = []
def fail(where, msg): problems.append(f"{where}: {msg}")

def prose(text):
    """Text outside fenced code blocks and inline code."""
    text = re.sub(r"```.*?```", "", text, flags=re.S)
    return re.sub(r"`[^`]*`", "", text)

cards = sorted(f for f in glob.glob("modules/[A-Z][0-9]*-*.md"))
for f in cards:
    s = open(f).read()
    draft = "**Status:** draft" in s
    for sec in ("## Steps", "## Say", "## Cleanup") if draft else ("## Framing", "## Steps", "## Say", "## Cleanup"):
        if sec not in s:
            fail(f, f"missing section '{sec}'")
    if not s.lstrip().startswith("# "):
        fail(f, "first line is not the '# ID · Title' heading")
    if "<!-- nav:start -->" not in s:
        fail(f, "no nav markers (run modules/build-nav.py)")
    if not draft and "## Steps" in s:
        steps = s[s.index("## Steps"):]
        steps = steps[:steps.index("\n## ", 5)] if "\n## " in steps[5:] else steps
        blocks = re.split(r"(?m)^(\*\*\d+[^*\n]*\*\*)$", steps)
        for i in range(1, len(blocks), 2):
            head, body = blocks[i], blocks[i + 1]
            lines = [l for l in body.splitlines() if l.strip()]
            if not lines or not lines[0].startswith("- **Go to:**"):
                fail(f, f"step {head.strip('*')} does not open with '- **Go to:**'")
            if not any(l.startswith("- **See:**") for l in lines):
                fail(f, f"step {head.strip('*')} has no '- **See:**'")
            for j, l in enumerate(lines):
                if l.startswith("```bash") and (j == 0 or not lines[j - 1].startswith("- **Run:**")):
                    fail(f, f"step {head.strip('*')}: a bash block without '- **Run:**' above it")

# House style: no em dashes or arrows in prose (code and diagrams excluded).
for f in cards + ["README.md", "modules/README.md"] + glob.glob("modules/tracks/*.md"):
    p = prose(open(f).read())
    if "—" in p:
        fail(f, "em dash in prose")
    if re.search(r"→|←|⇒| -> | => ", p):
        fail(f, "arrow in prose")

# Relative links in markdown must resolve.
for f in cards + ["README.md", "modules/README.md"] + glob.glob("modules/tracks/*.md"):
    base = os.path.dirname(f)
    for target in re.findall(r"\]\(([^)\s]+)\)", prose(open(f).read()) + "".join(re.findall(r"\[[^\]]*\]\([^)]*\)", open(f).read()))):
        if re.match(r"^[a-z]+:", target) or target.startswith("#"):
            continue
        path = os.path.normpath(os.path.join(base, target.split("#")[0]))
        if path and not os.path.exists(path):
            fail(f, f"broken link: {target}")

# Every module in the table has a card, and every card is in the table.
table = set(re.findall(r"^\| \[([A-Z]\d+)\]\(([^)]+)\)", open("modules/README.md").read(), re.M))
ids_in_table = {i for i, _ in table}
for i, path in table:
    if not os.path.exists(os.path.join("modules", path)):
        fail("modules/README.md", f"{i} links to missing {path}")
for f in cards:
    i = os.path.basename(f).split("-")[0]
    if i not in ids_in_table:
        fail(f, "not in the module table in modules/README.md")

# Syntax: shell, Python, gateway YAML (placeholders filled with dummies).
for f in glob.glob("*.sh") + glob.glob("scripts/*.sh") + glob.glob("deploy/*.sh") + glob.glob("modules/*.sh") + glob.glob("modules/files/*.sh") + glob.glob("tools/**/*.sh", recursive=True):
    r = subprocess.run(["bash", "-n", f], capture_output=True, text=True)
    if r.returncode:
        fail(f, "bash syntax: " + r.stderr.strip()[:200])
for f in glob.glob("**/*.py", recursive=True):
    if "node_modules" in f:
        continue
    try:
        py_compile.compile(f, doraise=True)
    except py_compile.PyCompileError as e:
        fail(f, "python syntax: " + str(e)[:200])
try:
    import yaml
    for f in glob.glob("gateway/*.yaml"):
        text = re.sub(r"\$\{[A-Z_]+\}", "placeholder", open(f).read())
        try:
            list(yaml.safe_load_all(text))
        except yaml.YAMLError as e:
            fail(f, "yaml: " + str(e).splitlines()[0][:200])
except ImportError:
    print("note: PyYAML not installed, gateway YAML not parsed")

# Generated pages must be current: rebuilding them changes nothing.
before = subprocess.run(["git", "status", "--porcelain", "."], capture_output=True, text=True).stdout
subprocess.run([sys.executable, "modules/build-nav.py", "modules"], capture_output=True, text=True)
after = subprocess.run(["git", "status", "--porcelain", "."], capture_output=True, text=True).stdout
if after != before:
    changed = sorted(set(after.splitlines()) - set(before.splitlines()))
    fail("generated pages", "out of date, run `python3 modules/build-nav.py modules` and commit: " + ", ".join(l[3:] for l in changed)[:300])

# Customer names (list supplied by a CI secret, never stored in this repo).
names = [n.strip() for n in os.environ.get("CUSTOMER_NAMES", "").split(",") if n.strip()]
if names:
    pat = re.compile(r"\b(" + "|".join(map(re.escape, names)) + r")\b", re.I)
    repo = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True).stdout.strip()
    # The whole repo, not just this lab. NUL-separated so names with spaces are scanned too.
    for f in subprocess.run(["git", "ls-files", "-z"], capture_output=True, text=True, cwd=repo).stdout.split("\0"):
        if not f:
            continue
        f = os.path.join(repo, f)
        if f.endswith((".png", ".jpg", ".webp", ".ico", ".tgz")) or "node_modules" in f or not os.path.lexists(f):
            continue  # images, or a file deleted in the working tree (CI checks out everything)
        try:
            m = pat.search(open(f, errors="ignore").read())
        except OSError as e:
            fail(f, f"could not read it for the customer-name check ({e.__class__.__name__})")
            continue
        if m:
            fail(f, "contains a customer name (list from CUSTOMER_NAMES)")

if problems:
    print(f"{len(problems)} problem(s):")
    print("\n".join("  " + p for p in problems))
    sys.exit(1)
print(f"content checks: OK ({len(cards)} cards)")
