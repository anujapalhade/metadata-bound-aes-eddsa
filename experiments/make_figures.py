"""Draw all figures of the paper in a simple, light-coloured style."""
import csv
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Polygon

plt.rcParams.update({"font.family": "Carlito", "font.size": 10, "axes.edgecolor": "#808080",
                     "axes.linewidth": 0.8, "xtick.color": "#404040", "ytick.color": "#404040",
                     "axes.labelcolor": "#262626", "savefig.dpi": 300})
EDGE, TXT = "#7F7F7F", "#262626"
BLUE, GREEN, ORANGE, YELLOW, PURPLE, RED, GREY = ("#DEEBF7", "#E2F0D9", "#FBE5D6", "#FFF2CC",
                                                  "#E9E3F1", "#F8D7D7", "#F2F2F2")


def box(ax, x, y, w, h, text, fill, fs=9.5, bold=False, ec=EDGE, lw=0.9, r=0.06):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={r}",
                                fc=fill, ec=ec, lw=lw))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, color=TXT,
            fontweight="bold" if bold else "normal", linespacing=1.15)


def arrow(ax, p, q, text=None, dashed=False, off=(0, 0.12), fs=8.5, color="#595959", rad=0.0):
    ax.add_patch(FancyArrowPatch(p, q, arrowstyle="-|>", mutation_scale=11, lw=1.0,
                                 color=color, linestyle="--" if dashed else "-",
                                 connectionstyle=f"arc3,rad={rad}"))
    if text:
        ax.text((p[0] + q[0]) / 2 + off[0], (p[1] + q[1]) / 2 + off[1], text, ha="center",
                va="center", fontsize=fs, color="#404040", style="italic")


def diamond(ax, cx, cy, w, h, text, fill=YELLOW, fs=8.5):
    ax.add_patch(Polygon([(cx, cy + h / 2), (cx + w / 2, cy), (cx, cy - h / 2), (cx - w / 2, cy)],
                         closed=True, fc=fill, ec=EDGE, lw=0.9))
    ax.text(cx, cy, text, ha="center", va="center", fontsize=fs, color=TXT, linespacing=1.1)


# ------------------------------------------------------------------ Fig. 1
def fig_architecture():
    fig, ax = plt.subplots(figsize=(9.2, 4.6))
    ax.set_xlim(0, 13.8); ax.set_ylim(-0.1, 6.9); ax.axis("off")
    # containers
    box(ax, 0.1, 0.55, 4.3, 6.2, "", BLUE, r=0.15)
    box(ax, 4.95, 1.55, 3.9, 4.2, "", ORANGE, r=0.15)
    box(ax, 9.4, 0.55, 4.3, 6.2, "", GREEN, r=0.15)
    ax.text(2.25, 6.42, "Data owner (client)", ha="center", fontsize=11, fontweight="bold", color=TXT)
    ax.text(6.9, 5.42, "Untrusted cloud storage", ha="center", fontsize=11, fontweight="bold", color=TXT)
    ax.text(11.55, 6.42, "Reader (client)", ha="center", fontsize=11, fontweight="bold", color=TXT)
    w_mods = ["W1  Nonce registry: refuse a used nonce",
              "W2  New 256-bit key k per file version",
              "W3  AES-256-GCM, metadata (f, v, o) as AAD",
              "W4  Wrap k under the owner's KEK",
              "W5  Build canonical manifest m",
              "W6  Sign m with Ed25519"]
    for i, t in enumerate(w_mods):
        box(ax, 0.35, 5.45 - i * 0.82, 3.8, 0.62, t, "white", fs=9)
    store = ["Ciphertext and tag  C ‖ T", "Wrapped key  W", "Manifest m and signature σ",
             "Public-key directory\n(not trusted by the reader)"]
    for i, t in enumerate(store):
        box(ax, 5.2, 4.45 - i * 0.78, 3.4, 0.6 if i < 3 else 0.72, t, "white", fs=9)
    r_mods = ["Pinned owner public keys",
              "R1  Signature valid (pinned key)",
              "R2  File name in m = requested f",
              "R3  SHA-256(C ‖ T) = hash in m",
              "R4  Unwrap k with KEK",
              "R5  GCM tag valid with AAD (f, v, o)"]
    for i, t in enumerate(r_mods):
        box(ax, 9.65, 5.45 - i * 0.82, 3.8, 0.62, t, PURPLE if i == 0 else "white", fs=9)
    arrow(ax, (4.4, 3.65), (4.95, 3.65), "(1) upload", off=(0, 0.2))
    arrow(ax, (8.85, 3.65), (9.4, 3.65), "(2) download", off=(0, 0.2))
    ax.plot([2.25, 2.25, 11.55], [0.55, 0.3, 0.3], ls="--", color="#595959", lw=1.0)
    arrow(ax, (11.55, 0.3), (11.55, 0.55), None, dashed=True)
    ax.text(6.9, 0.08, "(0) owner public key shared once, out of band (pinned by the reader)",
            ha="center", fontsize=8.5, style="italic", color="#404040")
    ax.text(11.55, 0.85, "Accept  |  Reject with code", ha="center", fontsize=9, color=TXT,
            fontweight="bold")
    fig.tight_layout(pad=0.2)
    fig.savefig("figures/fig1_architecture.png")
    plt.close(fig)


# ------------------------------------------------------------------ Fig. 2
def fig_flowchart():
    fig, ax = plt.subplots(figsize=(9.2, 6.4))
    ax.set_xlim(0, 14); ax.set_ylim(0, 10); ax.axis("off")
    ax.text(3.2, 9.7, "(a) Write path", ha="center", fontsize=11, fontweight="bold")
    ax.text(10.4, 9.7, "(b) Read path", ha="center", fontsize=11, fontweight="bold")
    W, H = 4.2, 0.6
    # write path
    x, cx = 1.1, 3.2
    steps = [(9.0, "Start: file P, name f, owner o", GREY),
             (8.05, "Read latest version; set v = v* + 1", BLUE)]
    for y, t, c in steps:
        box(ax, x, y, W, H, t, c, fs=9)
    diamond(ax, cx, 6.9, 3.0, 1.0, "W1: nonce N\nused before?")
    box(ax, 5.55, 6.6, 1.7, 0.6, "Reject\nE_NONCE", RED, fs=8.5)
    steps2 = [(5.5, "W2: new key k   W3: (C, T) = GCM(k, N, P, AAD)", BLUE),
              (4.55, "W4: W = wrap(KEK, k)", BLUE),
              (3.6, "W5: m = JCS(f, v, o, N, W, h(C‖T), size, ts, prev)", BLUE),
              (2.65, "W6: σ = Ed25519.Sign(sk, m)", BLUE),
              (1.7, "Upload C ‖ T, m, σ to the cloud", ORANGE),
              (0.75, "End: write accepted", GREEN)]
    for y, t, c in steps2:
        box(ax, x - 0.3, y, W + 0.6, H, t, c, fs=8.8)
    arrow(ax, (cx, 9.0), (cx, 8.65)); arrow(ax, (cx, 8.05), (cx, 7.4))
    arrow(ax, (cx + 1.5, 6.9), (5.55, 6.9)); ax.text(5.05, 7.05, "yes", fontsize=8.5)
    arrow(ax, (cx, 6.4), (cx, 6.1)); ax.text(cx + 0.12, 6.2, "no", fontsize=8.5)
    for y in (5.5, 4.55, 3.6, 2.65, 1.7):
        arrow(ax, (cx, y), (cx, y - 0.35))
    # read path
    cx = 10.4
    box(ax, 8.3, 9.0, W, H, "Start: request file f", GREY, fs=9)
    box(ax, 8.3, 8.05, W, H, "Download C ‖ T, m, σ", ORANGE, fs=9)
    arrow(ax, (cx, 9.0), (cx, 8.65)); arrow(ax, (cx, 8.05), (cx, 7.72))
    checks = [("R1: σ valid under\npinned key?", "E_SIG"), ("R2: m.f = f ?", "E_META"),
              ("R3: SHA-256(C‖T)\n= m.h ?", "E_HASH"), ("R4: unwrap k\nsucceeds?", "E_KEY"),
              ("R5: GCM tag valid\nwith AAD?", "E_TAG")]
    y = 7.3
    for t, code in checks:
        diamond(ax, cx, y, 3.0, 0.85, t, fs=8.2)
        box(ax, 12.45, y - 0.28, 1.45, 0.56, f"Reject\n{code}", RED, fs=8.2)
        arrow(ax, (cx + 1.5, y), (12.45, y)); ax.text(12.0, y + 0.1, "no", fontsize=8)
        arrow(ax, (cx, y - 0.425), (cx, y - 0.84 if t[:2] != "R5" else y - 0.84))
        ax.text(cx + 0.1, y - 0.62, "yes", fontsize=8)
        y -= 1.27
    box(ax, 8.3, 0.75, W, H, "Return plaintext P and log success", GREEN, fs=9)
    fig.tight_layout(pad=0.2)
    fig.savefig("figures/fig2_flowchart.png")
    plt.close(fig)


# ------------------------------------------------------------------ Fig. 3
def fig_latency():
    d = defaultdict(dict)
    order = []
    for r in csv.DictReader(open("results/summary.csv")):
        if r["size"] not in order:
            order.append(r["size"])
        d[r["model"]][r["size"]] = (float(r["write_median_ms"]), float(r["read_median_ms"]))
    styles = {"B1 AES-GCM": ("#9DC3E6", "#5B8DB8", "o", "-", "B1: AES-GCM only"),
              "B2 AES-GCM+Ed25519 (ciphertext)": ("#F4B183", "#C5804A", "s", "--",
                                                  "B2: AES-GCM + Ed25519 on ciphertext"),
              "P MB-AES-EdDSA": ("#A9D18E", "#6E9A52", "^", "-", "P: proposed MB-AES-EdDSA")}
    sizes_kb = [1, 10, 100, 1024, 10240, 102400]
    fig, axs = plt.subplots(1, 2, figsize=(9.2, 3.5))
    for k, (ax, title) in enumerate(zip(axs, ("(a) Write: encrypt + sign", "(b) Read: verify + decrypt"))):
        for m, (fc, ec, mk, ls, lab) in styles.items():
            ys = [d[m][s][k] for s in order]
            ax.plot(sizes_kb, ys, ls, color=ec, lw=1.4, marker=mk, ms=6.5, mfc=fc, mec=ec, label=lab)
        ax.set_xscale("log"); ax.set_yscale("log")
        ax.set_xticks(sizes_kb); ax.set_xticklabels(order)
        ax.set_xlabel("File size"); ax.set_ylabel("Median time (ms, log scale)")
        ax.set_title(title, fontsize=10.5, color=TXT)
        ax.grid(True, which="major", color="#E6E6E6", lw=0.7)
        ax.set_facecolor("#FCFCFC")
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
    axs[0].legend(frameon=False, fontsize=9, loc="upper left")
    fig.tight_layout()
    fig.savefig("figures/fig3_latency.png")
    plt.close(fig)


# ------------------------------------------------------------------ Fig. 4
def fig_steps():
    d = defaultdict(dict)
    for r in csv.DictReader(open("results/steps.csv")):
        d[r["size"]][r["step"]] = float(r["median_ms"])
    order = ["Encrypt (AES-GCM)", "Decrypt (AES-GCM)", "Hash (SHA-256)", "Wrap / unwrap key",
             "Sign / verify manifest"]
    cols = ["#BDD7EE", "#DDEBF7", "#F8CBAD", "#FFE699", "#C5E0B4"]
    fig, ax = plt.subplots(figsize=(9.2, 2.6))
    for i, size in enumerate(["100 MB", "1 MB"]):
        tot = sum(d[size].values()); left = 0
        for st, c in zip(order, cols):
            share = 100 * d[size][st] / tot
            ax.barh(i, share, left=left, color=c, edgecolor="#8C8C8C", lw=0.7, height=0.55,
                    label=st if i == 0 else None)
            if share > 4:
                ax.text(left + share / 2, i, f"{share:.0f}%", ha="center", va="center", fontsize=9)
            left += share
        ax.text(101, i, f"total {tot:.2f} ms", va="center", fontsize=9, color="#404040")
    ax.set_yticks([0, 1]); ax.set_yticklabels(["100 MB file", "1 MB file"])
    ax.set_xlim(0, 115); ax.set_xticks(range(0, 101, 20))
    ax.set_xlabel("Share of the proposed model's write + read time (%)")
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.legend(ncol=5, frameon=False, fontsize=8.6, loc="upper center", bbox_to_anchor=(0.47, 1.3))
    fig.tight_layout()
    fig.savefig("figures/fig4_steps.png")
    plt.close(fig)


# ------------------------------------------------------------------ Fig. 5
def fig_attacks():
    rows = list(csv.DictReader(open("results/attacks.csv")))
    attacks = [k for k in rows[0] if k.startswith("A")]
    labels = ["B1", "B2", "P (full)", "P − SIG", "P − AAD", "P − KEY", "P − REG", "P − PIN",
              "P − KEY − REG"]
    fig, ax = plt.subplots(figsize=(9.2, 3.9))
    for i, r in enumerate(rows):
        for j, a in enumerate(attacks):
            v = int(r[a])
            c = "#D9EDCF" if v == 1000 else ("#F8D7D7" if v == 0 else "#FFF2CC")
            ax.add_patch(plt.Rectangle((j, i), 1, 1, fc=c, ec="white", lw=2))
            ax.text(j + 0.5, i + 0.5, f"{v:,}", ha="center", va="center", fontsize=9.5, color=TXT,
                    fontweight="bold" if i == 2 else "normal")
    ax.set_xlim(0, len(attacks)); ax.set_ylim(len(rows), 0)
    ax.set_xticks([j + 0.5 for j in range(len(attacks))])
    ax.set_xticklabels([a.replace(" ", "\n", 1) for a in attacks], fontsize=9)
    ax.set_yticks([i + 0.5 for i in range(len(rows))]); ax.set_yticklabels(labels, fontsize=9.5)
    ax.xaxis.tick_top(); ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.add_patch(plt.Rectangle((0, 2), len(attacks), 1, fill=False, ec="#6E9A52", lw=1.6))
    fig.tight_layout()
    fig.savefig("figures/fig5_attacks.png")
    plt.close(fig)


if __name__ == "__main__":
    fig_architecture()
    fig_flowchart()
    fig_latency()
    fig_steps()
    fig_attacks()
    print("figures written")
