#!/usr/bin/env python3
"""Testcase 3 - EMBER2024: do do ben cua phat hien tinh truoc ma doc NE TRANH.

    python scripts/eval_ember2024.py                # PE: Win32 + Win64 + Dot_Net
    python scripts/eval_ember2024.py --max-per-type 5000

Nguon: FutureComputing4AI/EMBER2024 (Apache-2.0), du lieu tren HuggingFace
``joyce8/EMBER2024``, mo hinh tham chieu ``joyce8/EMBER2024-benchmark-models``.
Bo du lieu CHI chua dac trung da trich (JSON), KHONG chua file thuc thi -
an toan de chay tren may ca nhan.

Quy trinh (giong bai bao EMBER2024):
  1. Lay mau tu tap TEST (co ca lanh tinh lan doc) cua tuan cuoi cung, doc
     truc tiep tu file zip tren HuggingFace bang HTTP range - khong tai 4 GB.
  2. Chon nguong tai FPR 1% va 0.1% tren phan lanh tinh cua tap test.
  3. Ap NGUYEN nguong do len tap CHALLENGE: 6.315 mau ma doc luc dau qua mat
     duoc phan lon antivirus tren VirusTotal. Ty le bat duoc o day = recall
     truoc ma doc ne tranh. Tap challenge KHONG co mau lanh tinh.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
DEFAULT_DIR = REPO / "data" / "external" / "ember2024"
HF_DATASET = "datasets/joyce8/EMBER2024"
PE_TYPES = ("Win32", "Win64", "Dot_Net")
TARGET_FPRS = (0.01, 0.001)
SEED = 42


def _require_ember():
    try:
        import lightgbm  # noqa: F401
        from thrember.features import PEFeatureExtractor
    except ImportError as exc:  # pragma: no cover - phu thuoc tuy chon
        sys.exit(f"Thieu thu vien EMBER ({exc}). Cai: pip install -r requirements-ember.txt")
    return PEFeatureExtractor


def reservoir(lines, k: int, rng: random.Random, keep) -> list[str]:
    """Lay ngau nhien deu k dong thoa keep() ma khong can giu ca file trong RAM."""
    picked: list[str] = []
    seen = 0
    for line in lines:
        if not keep(line):
            continue
        seen += 1
        if len(picked) < k:
            picked.append(line)
        else:
            j = rng.randrange(seen)
            if j < k:
                picked[j] = line
    return picked


def _has_binary_label(line: str) -> bool:
    # Nhanh hon json.loads ca dong (~25 KB): truong label nam o dau dong.
    head = line[:600]
    return '"label": 0' in head or '"label": 1' in head


def stream_test_week(file_type: str, k: int, rng: random.Random) -> tuple[str, list[str]]:
    """Doc tuan CUOI cua <type>_test.zip qua HTTP, tra ve k dong ngau nhien."""
    from huggingface_hub import HfFileSystem

    handle = HfFileSystem().open(f"{HF_DATASET}/{file_type}_test.zip", "rb",
                                 block_size=8 * 1024 * 1024)
    with zipfile.ZipFile(handle) as archive:
        member = sorted(archive.namelist())[-1]
        with archive.open(member) as raw:
            lines = (b.decode("utf-8") for b in raw)
            return member, reservoir(lines, k, rng, _has_binary_label)


def vectorise(lines: list[str], extractor) -> tuple[np.ndarray, list[dict]]:
    vectors, meta = [], []
    for line in lines:
        raw = json.loads(line)
        vectors.append(np.asarray(extractor.process_raw_features(raw), dtype=np.float32))
        meta.append({"label": raw["label"], "file_type": raw["file_type"],
                     "family": raw.get("family"), "sha256": raw["sha256"]})
    return np.vstack(vectors), meta


def load_split(cache: Path, build) -> tuple[np.ndarray, list[dict]]:
    """Cache vector da trich - lan chay sau khong phai doc lai HuggingFace."""
    npz, js = cache.with_suffix(".npz"), cache.with_suffix(".json")
    if npz.is_file() and js.is_file():
        return np.load(npz)["X"], json.loads(js.read_text())
    X, meta = build()
    np.savez_compressed(npz, X=X)
    js.write_text(json.dumps(meta))
    return X, meta


def threshold_at_fpr(benign_scores: np.ndarray, fpr: float) -> float:
    """Nguong nho nhat sao cho ty le lanh tinh bi chan <= fpr."""
    return float(np.quantile(benign_scores, 1.0 - fpr, method="higher"))


def recall(scores: np.ndarray, thr: float) -> float:
    return float((scores > thr).mean()) if scores.size else float("nan")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DIR)
    parser.add_argument("--model", default="EMBER2024_PE.model")
    parser.add_argument("--max-per-type", type=int, default=8000,
                        help="so dong lay tu tap test cho moi loai file")
    args = parser.parse_args()

    Extractor = _require_ember()
    import lightgbm as lgb
    from sklearn.metrics import roc_auc_score

    model_path = args.data_dir / args.model
    challenge_dir = args.data_dir / "challenge"
    if not model_path.is_file() or not challenge_dir.is_dir():
        sys.exit(f"Thieu {model_path} hoac {challenge_dir} - chay: make ember-fetch")

    extractor, rng = Extractor(), random.Random(SEED)
    cache_dir = args.data_dir / "cache"
    cache_dir.mkdir(exist_ok=True)
    booster = lgb.Booster(model_file=str(model_path))
    started = time.time()

    test_X, test_meta = [], []
    for ftype in PE_TYPES:
        def build(ftype=ftype):
            member, lines = stream_test_week(ftype, args.max_per_type, rng)
            print(f"  [{ftype}] {member}: lay {len(lines)} dong", flush=True)
            return vectorise(lines, extractor)
        X, meta = load_split(cache_dir / f"test_{ftype}_{args.max_per_type}", build)
        test_X.append(X)
        test_meta += meta

    def build_challenge():
        lines = [line for path in sorted(challenge_dir.glob("*.jsonl"))
                 for line in path.open(encoding="utf-8")
                 if json.loads(line)["file_type"] in PE_TYPES]
        return vectorise(lines, extractor)
    ch_X, ch_meta = load_split(cache_dir / "challenge_PE", build_challenge)

    test_scores = booster.predict(np.vstack(test_X))
    ch_scores = booster.predict(ch_X)
    y = np.array([m["label"] for m in test_meta])
    benign, malware = test_scores[y == 0], test_scores[y == 1]

    result = {
        "model": args.model,
        "test": {"n_benign": int(benign.size), "n_malicious": int(malware.size),
                 "roc_auc": float(roc_auc_score(y, test_scores))},
        "challenge": {"n": int(ch_scores.size)},
        "at_fpr": {},
    }
    print(f"\nTap TEST (tuan cuoi, PE): {benign.size} lanh tinh + {malware.size} doc"
          f" | ROC-AUC = {result['test']['roc_auc']:.4f}")
    print(f"Tap CHALLENGE (PE, toan ma doc ne tranh): {ch_scores.size} mau\n")
    print(f"{'FPR muc tieu':>12} {'nguong':>8} {'FPR thuc':>9} {'recall TEST':>12} {'recall CHALLENGE':>17}")
    for fpr in TARGET_FPRS:
        thr = threshold_at_fpr(benign, fpr)
        row = {"threshold": thr, "fpr_real": recall(benign, thr),
               "recall_test": recall(malware, thr), "recall_challenge": recall(ch_scores, thr),
               "recall_challenge_by_type": {}}
        for ftype in PE_TYPES:
            s = ch_scores[[m["file_type"] == ftype for m in ch_meta]]
            row["recall_challenge_by_type"][ftype] = recall(s, thr)
        result["at_fpr"][str(fpr)] = row
        print(f"{fpr:>12.1%} {thr:>8.4f} {row['fpr_real']:>9.2%} {row['recall_test']:>12.2%}"
              f" {row['recall_challenge']:>17.2%}")

    thr = result["at_fpr"]["0.01"]["threshold"]
    print("\nRecall CHALLENGE theo loai file (FPR 1%):")
    for ftype, value in result["at_fpr"]["0.01"]["recall_challenge_by_type"].items():
        print(f"  {ftype:<8} {value:.2%}")

    by_family: dict[str, list[float]] = defaultdict(list)
    for meta, score in zip(ch_meta, ch_scores):
        by_family[meta["family"] or "(khong ro)"].append(score)
    top = Counter({f: len(s) for f, s in by_family.items()}).most_common(10)
    print("\nRecall CHALLENGE theo ho ma doc (FPR 1%, 10 ho dong nhat):")
    result["challenge"]["by_family"] = {}
    for family, count in top:
        value = recall(np.array(by_family[family]), thr)
        result["challenge"]["by_family"][family] = {"n": count, "recall": value}
        print(f"  {family:<14} n={count:<5} {value:.2%}")

    out = args.data_dir / "eval_results.json"
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False))
    print(f"\nXong sau {time.time() - started:.0f}s - ket qua: {out.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
