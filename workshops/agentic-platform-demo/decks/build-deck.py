#!/usr/bin/env python3
# Rebuilds the module data in decks/index.html from the module cards and environment-diagram.html,
# so the deck's per-module slides (framing, what you will see, the lit-up diagram) stay in sync.
# Also fills decks/runbook.html (the presenter's step-by-step) from the same cards.
# Run after changing a module card or the diagram: python3 decks/build-deck.py   (build-nav.py also runs it)
import html, json, os, re, sys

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

from html.parser import HTMLParser

class _SlideText(HTMLParser):
    """Visible text of one intro slide as talk-track lines, plus its speaker notes."""
    def __init__(self):
        super().__init__(); self.stack = []; self.items = []; self.notes = ""; self.buf = None
    def handle_starttag(self, tag, attrs):
        cls = dict(attrs).get("class") or ""
        if tag == "div": self.stack.append(cls)
        # A full-bleed image slide (the vision section): its alt text says what is on the slide.
        if tag == "img" and dict(attrs).get("alt"): self.items.append(("img", "", " ".join(dict(attrs)["alt"].split())))
        if tag in ("p", "li", "h3", "aside", "h2", "h1"):
            # An unclassed <p> inside a slot box takes the box's class, so it can be grouped.
            self.buf = [tag, cls or ("in-" + self.stack[-1] if self.stack and self.stack[-1].startswith("slot") else ""), ""]
    def handle_endtag(self, tag):
        if tag == "div" and self.stack: self.stack.pop()
        if self.buf and tag == self.buf[0]:
            t, cls, txt = self.buf; txt = " ".join(txt.split()); self.buf = None
            if not txt: return
            if t == "aside": self.notes = txt
            elif t in ("h1", "h2") or "eyebrow" in cls: return
            else: self.items.append((t, cls, txt))
    def handle_data(self, d):
        if self.buf: self.buf[2] += d

def _group(items):
    """Fold runs of revision or slot chips into one item: 'rev 1, rev 2, rev 3 (current)'."""
    out = []
    for t, cls, txt in items:
        c = cls.split()
        if c and c[0] == "lbl":
            if out and out[-1][1] == "flow": out[-1] = (t, "flow", out[-1][2] + "; " + txt)
            else: out.append((t, "flow", txt))
        elif c and c[0] in ("rev", "in-slot"):
            label = txt + (" (current)" if "cur" in c else " (running)" if "on" in c else "")
            if out and out[-1][1] == "chips": out[-1] = (t, "chips", out[-1][2] + ", " + label)
            else: out.append((t, "chips", label))
        else: out.append((t, cls, txt))
    return out

def _lines(items):
    items = _group(items)
    out, i = [], 0
    while i < len(items):
        t, cls, txt = items[i]; nxt = items[i + 1] if i + 1 < len(items) else None
        if cls == "chips":
            if out and "b" in out[-1]: out[-1]["d"] = (out[-1].get("d", "") + ". " if out[-1].get("d") else "") + txt
            else: out.append({"d": txt})
        elif cls == "flow": out.append({"b": "Between them", "d": txt})
        elif "zt" in cls.split(): out.append({"h": txt})
        elif cls.split()[:1] in (["pt"], ["ft"]):
            d = nxt[2] if nxt and (nxt[1].split()[:1] == ["pd"] or (cls.split()[:1] == ["ft"] and not nxt[1])) else ""
            out.append({"b": txt, "d": d}); i += 1 if d else 0
        elif cls.split()[:1] == ["k"] and nxt and nxt[0] == "p" and not nxt[1]: out.append({"b": txt, "d": nxt[2]}); i += 1
        elif cls.split()[:1] == ["t"] and nxt and "d" in nxt[1].split(): out.append({"b": txt, "d": nxt[2]}); i += 1
        elif "k" in cls.split() and nxt and nxt[0] == "h3":
            d = items[i + 2][2] if i + 2 < len(items) and items[i + 2][0] == "p" and not items[i + 2][1] else ""
            out.append({"b": nxt[2], "d": d, "tag": txt}); i += 2 if d else 1
        elif t == "h3" and nxt and nxt[0] == "p" and not nxt[1]: out.append({"b": txt, "d": nxt[2]}); i += 1
        else: out.append({"d": txt})
        i += 1
    return out

def slides():
    deck = open(DECK).read()
    deck = deck[:deck.index(START)] if START in deck else deck
    out = []
    for m in re.finditer(r'<section([^>]*)>(.*?)</section>', deck, re.S):
        attrs, body = m.groups()
        sid = re.search(r'id="([^"]+)"', attrs); top = re.search(r'data-topics="([^"]+)"', attrs)
        if not sid or not top or top.group(1) == "chain": continue
        h = re.search(r"<h[12][^>]*>(.*?)</h[12]>", body, re.S)
        dt = re.search(r'data-title="([^"]+)"', attrs)
        p = _SlideText(); p.feed(body)
        out.append({"id": sid.group(1), "topics": top.group(1), "title": re.sub(r"<[^>]+>", "", h.group(1)).strip() if h else html.unescape(dt.group(1)) if dt else sid.group(1),
                    "notes": p.notes, "lines": _lines(p.items)})
    return out

def write_runbook(mods):
    cards = {k: {"title": v["title"], "area": v["area"], "min": v["min"], "file": v["file"],
                 "framing": v["framing"], "see": v.get("see", ""), "md": card_body(os.path.join(ROOT, "modules", v["file"]))} for k, v in mods.items()}
    rs, re_ = "<!-- build:runbook -->", "<!-- /build:runbook -->"
    block = (rs + "\n<script>const CARDS = " + json.dumps(cards).replace("</", "<\\/") + ";\nconst SLIDES = "
             + json.dumps(slides()).replace("</", "<\\/") + ";</script>\n" + re_)
    rb = open(RUNBOOK).read()
    open(RUNBOOK, "w").write(rb[:rb.index(rs)] + block + rb[rb.index(re_) + len(re_):])

def main():
    readme = open(os.path.join(ROOT, "modules", "README.md")).read()
    mods = {}
    for m in re.finditer(r"\| \[([A-Z]\d+)\]\(([^)]+\.md)\) \| ([^|]+) \| ([^|]+) \| ([^|]+) \|", readme):
        mid, f, area, title, mins = m.groups()
        mods[mid] = {"file": f, "area": area.strip(), "title": title.strip(), "min": mins.strip(),
                     "framing": framing(os.path.join(ROOT, "modules", f))}
    dia = open(os.path.join(ROOT, "environment-diagram.html")).read()
    for m in re.finditer(r'\n\s+([A-Z]\d+): \{t: "([^"]*)", a: "([^"]*)", k: "([^"]*)",\s*\n\s+p: "([^"]*)",\s*\n\s+s: "([^"]*)"\}', dia):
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
