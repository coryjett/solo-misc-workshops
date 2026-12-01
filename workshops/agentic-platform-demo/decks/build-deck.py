#!/usr/bin/env python3
# Rebuilds the module data in decks/index.html from the module cards and environment-diagram.html,
# so the deck's per-module slides (framing, what you will see, the lit-up diagram) stay in sync.
# Also fills decks/runbook.html (the presenter's step-by-step) from the same cards.
# Run after changing a module card or the diagram: python3 decks/build-deck.py   (build-nav.py also runs it)
import json, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DECK = os.path.join(ROOT, "decks", "index.html")
RUNBOOK = os.path.join(ROOT, "decks", "runbook.html")
START, END = "<!-- build:modules -->", "<!-- /build:modules -->"

def framing(path):
    text = open(path).read()
    m = re.search(r"## Framing\n(.*?)\n(?:\*\*Proves|## )", text, re.S)
    return [l[2:].strip() for l in (m.group(1) if m else "").splitlines() if l.startswith("- ")]

def card_body(path):
    """Card markdown for the presenter runbook: no title, nav, area line or framing (those are on the slide)."""
    text = re.sub(r"<!-- nav:start -->.*?<!-- nav:end -->\n?", "", open(path).read(), flags=re.S)
    text = re.sub(r"\A# .*\n", "", text)
    text = re.sub(r"^\*\*Area:\*\*.*\n", "", text, flags=re.M)
    text = re.sub(r"## Framing\n.*?(?=\*\*Proves|\n## )", "", text, flags=re.S)
    return text.strip() + "\n"

def write_runbook(mods):
    cards = {k: {"title": v["title"], "area": v["area"], "min": v["min"], "file": v["file"],
                 "framing": v["framing"], "md": card_body(os.path.join(ROOT, "modules", v["file"]))} for k, v in mods.items()}
    rs, re_ = "<!-- build:runbook -->", "<!-- /build:runbook -->"
    block = rs + "\n<script>const CARDS = " + json.dumps(cards).replace("</", "<\\/") + ";</script>\n" + re_
    rb = open(RUNBOOK).read()
    open(RUNBOOK, "w").write(rb[:rb.index(rs)] + block + rb[rb.index(re_) + len(re_):])

def main():
    readme = open(os.path.join(ROOT, "modules", "README.md")).read()
    mods = {}
    for m in re.finditer(r"\| \[([A-Z]\d)\]\(([^)]+\.md)\) \| ([^|]+) \| ([^|]+) \| ([^|]+) \|", readme):
        mid, f, area, title, mins = m.groups()
        mods[mid] = {"file": f, "area": area.strip(), "title": title.strip(), "min": mins.strip(),
                     "framing": framing(os.path.join(ROOT, "modules", f))}
    dia = open(os.path.join(ROOT, "environment-diagram.html")).read()
    for m in re.finditer(r'\n\s+([A-Z]\d): \{t: "([^"]*)", a: "([^"]*)", k: "([^"]*)",\s*\n\s+p: "([^"]*)",\s*\n\s+s: "([^"]*)"\}', dia):
        mid, t, a, k, p, s = m.groups()
        if mid in mods:
            mods[mid].update({"keys": k, "proves": p, "see": s})
    parents = json.loads(re.search(r'\[("[a-z]+box:[^\]]*)\]', dia).group(0))
    svg = re.search(r'<svg id="map".*?</svg>', dia, re.S).group(0).replace('<svg id="map"', '<svg class="map"')
    style = re.search(r"<style>(.*?)</style>", dia, re.S).group(1)
    light = re.search(r":root\{([^}]*)\}", style).group(1)
    rules = [l for l in style.splitlines() if re.match(r"(svg|\.(cluster|cp|dp|ext|opt|actor|chip|a|trust))[ .{\[]", l)]
    scoped = "\n".join(".dia " + l.replace("svg.focus", "svg.map.focus") if not l.startswith("svg") else ".dia " + l.replace("svg.focus", "svg.map.focus") for l in rules)
    block = (f"{START}\n<style>\n/* Diagram styles copied from environment-diagram.html, scoped to .dia; light palette on its own panel. */\n"
             f".dia{{{light}background:var(--bg);border-radius:14px;padding:12px}}\n{scoped}\n.dia svg{{min-width:0}}\n</style>\n"
             f"<template id=\"diagram\">{svg}</template>\n"
             f"<script>const MODDATA = {json.dumps(mods)};\nconst DIAGRAM_PARENTS = {json.dumps(parents)};</script>\n{END}")
    deck = open(DECK).read()
    if START in deck:
        deck = deck[:deck.index(START)] + block + deck[deck.index(END) + len(END):]
    else:
        deck = deck.replace("<script>\nconst MODULES", block + "\n<script>\nconst MODULES", 1)
    open(DECK, "w").write(deck)
    write_runbook(mods)
    missing = [k for k, v in mods.items() if "keys" not in v]
    print(f"deck: {len(mods)} modules" + (f"; no diagram entry for {', '.join(missing)}" if missing else ""))

if __name__ == "__main__":
    sys.exit(main())
