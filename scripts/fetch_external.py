#!/usr/bin/env python3
"""Tai du lieu NGOAI cho testcase 3 (EMBER2024) va testcase 4 (bao cao CAPE).

    python scripts/fetch_external.py ember            # ~32 MB + 5 model (~18 MB)
    python scripts/fetch_external.py hf-cape          # 150 bao cao, ~2.4 GB
    python scripts/fetch_external.py hf-cape --count 50

Ca hai deu la DU LIEU, khong co file thuc thi:
  * EMBER2024 (Apache-2.0)  - dac trung PE da trich dang JSON.
  * unileon-robotics/malware-samples (CC BY-NC-SA 4.0) - chi lay thu muc
    JSON/ (bao cao CAPEv2), KHONG tai thu muc mau .exe.
Testcase 2 (MalwareBazaar) co script rieng: scripts/fetch_malwarebazaar.py.
"""

from __future__ import annotations

import argparse
import json
import random
import zipfile
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "data" / "external"
EMBER_DATA = "joyce8/EMBER2024"
EMBER_MODELS = "joyce8/EMBER2024-benchmark-models"
EMBER_WANTED = ("EMBER2024_PE.model", "EMBER2024_Win32.model", "EMBER2024_Win64.model",
                "EMBER2024_Dot_Net.model", "EMBER2024_all.model")
HF_CAPE = "unileon-robotics/malware-samples"
SEED = 42
#: Bao cao tren 60 MB chiem it nhung nang - bo qua de mau vua may ca nhan.
SIZE_CAP_MB = 60


def fetch_ember(out: Path) -> None:
    from huggingface_hub import hf_hub_download

    out.mkdir(parents=True, exist_ok=True)
    archive = hf_hub_download(EMBER_DATA, "challenge.zip", repo_type="dataset", local_dir=out)
    with zipfile.ZipFile(archive) as handle:
        handle.extractall(out / "challenge")      # chi la file .jsonl dac trung
    for name in EMBER_WANTED:
        hf_hub_download(EMBER_MODELS, name, local_dir=out)
        print(f"  {name}")
    print(f"EMBER2024 -> {out}")


def fetch_hf_cape(out: Path, count: int) -> None:
    from huggingface_hub import HfApi, hf_hub_download

    items = [x for x in HfApi().list_repo_tree(HF_CAPE, path_in_repo="JSON",
                                                repo_type="dataset", expand=True)
             if getattr(x, "size", None)]
    pool = sorted((x for x in items if x.size <= SIZE_CAP_MB * 1024 ** 2), key=lambda x: x.path)
    pick = random.Random(SEED).sample(pool, min(count, len(pool)))
    print(f"{len(items)} bao cao, {len(pool)} <= {SIZE_CAP_MB} MB, chon {len(pick)} (seed {SEED})"
          f" ~ {sum(x.size for x in pick) / 1024 ** 3:.2f} GB")
    out.mkdir(parents=True, exist_ok=True)
    (out / "sample_manifest.json").write_text(json.dumps(
        {"repo": HF_CAPE, "seed": SEED, "size_cap_mb": SIZE_CAP_MB, "total_reports": len(items),
         "eligible": len(pool), "picked": [x.path for x in pick]}, indent=1))
    hf_hub_download(HF_CAPE, "malware_families/malware_families.csv",
                    repo_type="dataset", local_dir=out)
    for i, item in enumerate(pick, 1):
        hf_hub_download(HF_CAPE, item.path, repo_type="dataset", local_dir=out)
        if i % 25 == 0:
            print(f"  {i}/{len(pick)}")
    print(f"Bao cao CAPE -> {out / 'JSON'}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("what", choices=("ember", "hf-cape"))
    parser.add_argument("--count", type=int, default=150, help="so bao cao CAPE (hf-cape)")
    args = parser.parse_args()
    if args.what == "ember":
        fetch_ember(OUT / "ember2024")
    else:
        fetch_hf_cape(OUT / "hf_cape", args.count)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
