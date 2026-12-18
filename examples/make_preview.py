#!/usr/bin/env python3
"""Build assets/preview.png from the REAL Java avalanche output.

Reads examples/round-diffusion.csv and examples/avalanche-summary.txt
(produced by `java -cp out aes.AvalancheDemo`), so every number on the
chart matches the verified run quoted in the README.
"""
import csv
import pathlib

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

root = pathlib.Path(__file__).resolve().parent.parent
rows = list(csv.DictReader(open(root / "examples" / "round-diffusion.csv")))
summary = dict(
    line.split("=", 1)
    for line in (root / "examples" / "avalanche-summary.txt").read_text().splitlines()
)
rounds = [int(r["round"]) for r in rows]
pct = [float(r["avg_bits_changed_pct"]) for r in rows]

fig, ax = plt.subplots(figsize=(9, 4.6), dpi=150)
ax.plot(rounds, pct, marker="o", linewidth=2.4, color="#1D2A32")
ax.axhline(50, linestyle="--", color="#20A145", label="ideal avalanche (50%)")
for x, y in zip(rounds, pct):
    ax.annotate(f"{y:.1f}%", (x, y), textcoords="offset points",
                xytext=(0, 8), ha="center", fontsize=8)
ax.set_xlabel("AES-128 round (0 = after initial AddRoundKey)")
ax.set_ylabel("avg. state bits changed (%)")
ax.set_title(
    "AES avalanche: 1-bit plaintext flip, diffusion per round\n"
    f"{summary['trials']} trials, seed {summary['seed']} — final: "
    f"plaintext flip {float(summary['plaintext_flip_pct']):.2f}%, "
    f"key flip {float(summary['key_flip_pct']):.2f}%"
)
ax.set_xticks(rounds)
ax.set_ylim(0, 62)
ax.grid(alpha=0.25)
ax.legend(loc="lower right")
fig.tight_layout()
out = root / "assets" / "preview.png"
fig.savefig(out)
print(f"wrote {out}")
