# Metadata-Bound AES-GCM with Ed25519 (MB-AES-EdDSA)

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24819325.svg)](https://doi.org/10.5281/zenodo.24819325)

Code and data for the paper:

> A. Palhade and P. Vikhar, "Metadata-Bound AES-GCM with Ed25519 Signatures for Detecting
> Tampering, File Swapping and Nonce Reuse in Cloud Storage" (conference paper, 2026).
>
> Code archive: https://doi.org/10.5281/zenodo.24819325

MB-AES-EdDSA is a small client-side model for tamper-evident cloud storage. Each file version
is encrypted with AES-256-GCM under its own key, the file name, version and owner are passed to
GCM as associated data, and a canonical manifest is signed with Ed25519 and checked against a
pinned owner key. A nonce registry refuses repeated nonces.

## Contents

| Path | What it holds |
|---|---|
| `mbae/models.py` | B1 (AES-GCM), B2 (AES-GCM + Ed25519 on ciphertext), P (proposed) and its ablations |
| `mbae/store.py` | Untrusted in-memory cloud store with version history and a key directory |
| `mbae/attacks.py` | Attacks A1–A6 and the normal-read check |
| `experiments/` | Scripts for every table and figure in the paper |
| `results/` | Raw and summarised measurements (CSV) |
| `figures/` | Figures used in the paper |
| `tests/` | Unit tests |

## Run

```bash
pip install -r requirements.txt
export PYTHONPATH=$PWD
python -m pytest -q tests
python experiments/run_signatures.py   # Table 4
python experiments/run_perf.py         # Fig. 3, Fig. 4, Table 5, storage
python experiments/run_attacks.py      # Fig. 5 (1,000 trials per model and attack)
python experiments/run_stats.py        # medians, Mann-Whitney U, Holm, Cliff's delta, Wilson
python experiments/make_figures.py     # all figures
```

The full run takes about five minutes on a 2-vCPU machine.

## Results in brief

| Model | A1 tamper | A2 swap | A3 metadata | A4 key substitution | A5 nonce reuse | A6 rollback |
|---|---|---|---|---|---|---|
| B1 AES-GCM | 1000 | 0 | 0 | 0 | 0 | 0 |
| B2 AES-GCM + Ed25519 (ciphertext) | 1000 | 0 | 0 | 0 | 0 | 0 |
| **P MB-AES-EdDSA** | **1000** | **1000** | **1000** | **1000** | **1000** | 0 |

Rollback (A6) needs a trusted record of the latest version, which a client-side model cannot
provide; anchoring the manifest digest in a permissioned ledger is the next step of this work.

## Platform used for the paper

Python 3.13.18, cryptography 50.0.1 on OpenSSL 4.0.2, NumPy 2.5.3, SciPy 1.18.1,
Intel Xeon VM with 2 vCPUs and 7.8 GB RAM, Linux 6.18.

## Authors

Anuja Palhade, Department of Computer Science and Engineering, Vikrant University, Gwalior — palhadeanuja@gmail.com
Pradnya Vikhar, Department of Computer Science and Engineering, Vikrant University, Gwalior

## License

MIT
