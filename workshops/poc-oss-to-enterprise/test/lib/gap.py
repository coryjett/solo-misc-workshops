#!/usr/bin/env python3
"""Reads probe output (<epoch-ms> <status> per line) and reports the interruption: failed attempts,
the longest run of failures (last success before it to first success after it), and the statuses seen."""
import os, sys, collections
rows = [l.split() for l in sys.stdin if l.strip() and l.split()[0].isdigit()]
rows = [(int(t), s) for t, s in rows]
fails = [r for r in rows if r[1] != "200"]
best, cur_start, prev_ok = (0, None, None), None, None
for t, s in rows:
    if s == "200":
        if cur_start is not None:
            gap = t - (prev_ok if prev_ok is not None else cur_start)
            if gap > best[0]: best = (gap, prev_ok, t)
            cur_start = None
        prev_ok = t
    elif cur_start is None:
        cur_start = t
open_ended = cur_start is not None
patch = int(os.environ.get("PATCH_MS", "0") or 0)
where = f" gap_from_patch=+{(best[1] or 0) - patch}ms..+{best[2] - patch}ms" if patch and best[2] else ""
window = f" window={(rows[-1][0] - rows[0][0]) // 1000}s" if rows else ""
seen = collections.Counter(s for _, s in fails)
print(f"attempts={len(rows)} failed={len(fails)} longest_gap_ms={best[0]}"
      + where + window + (" STILL-FAILING-AT-END" if open_ended else "")
      + " statuses=" + ",".join(f"{k}x{v}" for k, v in seen.most_common()))
