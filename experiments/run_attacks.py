"""E3: run every attack against every model (1,000 trials each)."""
import csv
import random
import sys

from mbae import all_models
from mbae.attacks import ATTACKS, normal_read

TRIALS = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
random.seed(2026)
names = [m.name for m in all_models(None)]
rows = []
for i, name in enumerate(names):
    factory = lambda s, i=i: all_models(s)[i]
    row = {"model": name}
    for label, attack in ATTACKS:
        row[label] = sum(attack(factory) for _ in range(TRIALS))
    row["Normal reads wrongly rejected"] = sum(normal_read(factory) for _ in range(TRIALS))
    rows.append(row)
    print(row, flush=True)
with open("results/attacks.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)
