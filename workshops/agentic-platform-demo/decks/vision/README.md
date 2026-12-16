# Vision slides

Solo's standard pitch, as full-bleed image slides in the shared deck. They show only when the link names the `vision` topic (aliases `pitch`, `strategy`), for example `index.html#vision+overview+kagent+demo/K1-K4`.

**Source:** the Solo agentic vision and strategy deck, 2026-11-30 (32 pages). The PDF is not kept in this repo.

**Used (21 pages, in source order):** 1 to 7, 13, 16 to 25, 30 to 32. Images are named by deck order and topic (`01-app-evolution.webp` is source page 1, `08-data-fabric.webp` is page 13, and so on).

**Left out, and why:**
- Pages 8 to 10, capability wheels: roadmap-ish feature lists.
- Page 11, logo wall: customer names.
- Page 12, momentum stats: roadmap-style claims that date quickly.
- Pages 14 and 15: duplicates of pages 6 and 2.
- Pages 26 and 27: photos of people.
- Page 28, release stats: a release announcement.
- Page 29, quotes: customer names.

**Refresh** (from `workshops/agentic-platform-demo/decks`, with poppler and libwebp installed):

```bash
pdftoppm -f <page> -l <page> -singlefile -scale-to-x 1920 -scale-to-y 1080 -png "<deck>.pdf" /tmp/slide
cwebp -q 80 -m 6 /tmp/slide.png -o vision/<NN>-<topic>.webp
```

Then update the matching `<section data-topics="vision">` in `index.html`: the image path, its alt text (what the slide shows) and the `<aside>` talk track (one to three plain sentences, no roadmap claims, no customer names). Run `python3 modules/build-nav.py modules` from `workshops/agentic-platform-demo` so the runbook picks up the change. Keep each image under about 300 KB.
