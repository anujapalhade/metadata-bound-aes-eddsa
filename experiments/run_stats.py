"""Statistics: medians, 95th percentiles, Mann-Whitney U (P vs B2) with Holm
correction, Cliff's delta, Kruskal-Wallis across B1/B2/P, Wilson intervals."""
import csv
import math
from collections import defaultdict

import numpy as np
from scipy import stats

d = defaultdict(lambda: defaultdict(list))
order = []
for r in csv.DictReader(open("results/perf_raw.csv")):
    if r["size"] not in order:
        order.append(r["size"])
    d[r["size"]][r["model"]].append((float(r["write_ms"]), float(r["read_ms"])))

B1, B2, P = "B1 AES-GCM", "B2 AES-GCM+Ed25519 (ciphertext)", "P MB-AES-EdDSA"


def cliff(a, b):
    a, b = np.asarray(a), np.asarray(b)
    gt = sum((x > b).sum() for x in a)
    lt = sum((x < b).sum() for x in a)
    return (gt - lt) / (len(a) * len(b))


summary, tests = [], []
for size in order:
    for m in (B1, B2, P):
        w = [x for x, _ in d[size][m]]
        r = [y for _, y in d[size][m]]
        summary.append({"size": size, "model": m, "n": len(w),
                        "write_median_ms": np.median(w), "write_p95_ms": np.percentile(w, 95),
                        "read_median_ms": np.median(r), "read_p95_ms": np.percentile(r, 95)})
    for k, op in ((0, "write"), (1, "read")):
        p_ = [v[k] for v in d[size][P]]
        b2 = [v[k] for v in d[size][B2]]
        b1 = [v[k] for v in d[size][B1]]
        u = stats.mannwhitneyu(p_, b2, alternative="two-sided")
        kw = stats.kruskal(b1, b2, p_)
        tests.append({"size": size, "op": op, "P_median": np.median(p_), "B2_median": np.median(b2),
                      "diff_ms": np.median(p_) - np.median(b2), "p_raw": u.pvalue,
                      "cliffs_delta": cliff(p_, b2), "kruskal_p": kw.pvalue})

# Holm correction over the 12 P-vs-B2 comparisons
idx = sorted(range(len(tests)), key=lambda i: tests[i]["p_raw"])
m, running = len(tests), 0.0
for rank, i in enumerate(idx):
    running = max(running, min(1.0, (m - rank) * tests[i]["p_raw"]))
    tests[i]["p_holm"] = running


def wilson(k, n, z=1.96):
    p = k / n
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0, c - h), min(1, c + h)


for name, rows in (("summary", summary), ("tests", tests)):
    with open(f"results/{name}.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
lo, hi = wilson(1000, 1000)
with open("results/wilson.txt", "w") as f:
    f.write(f"1000/1000: 95% Wilson interval [{lo:.4f}, {hi:.4f}]\n")
    lo0, hi0 = wilson(0, 1000)
    f.write(f"0/1000: 95% Wilson interval [{lo0:.4f}, {hi0:.4f}]\n")
for t in tests:
    print({k: (round(v, 4) if isinstance(v, float) else v) for k, v in t.items()})
print(open("results/wilson.txt").read())
