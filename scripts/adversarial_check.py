#!/usr/bin/env python3
"""Do do ben cua mo hinh tinh truoc cac thu doan ne tranh re tien.

    python scripts/adversarial_check.py --samples-dir /duong/dan/toi/mau-pe
    python scripts/adversarial_check.py --self-test        # dung mau PE tu sinh

Cau hoi can tra loi: ke tan cong chi sua header (don byte, doi ten section,
xoa checksum, bat co ASLR...) thi diem cua mo hinh tut bao nhieu, va co lat
han ket luan tu "doc hai" sang "sach" khong?

Doc ket qua:
* ``mean_drop`` lon  -> mo hinh dua qua nhieu vao dac trung de sua.
* ``flipped`` > 0    -> da co mau bi lat nhan, tuc la ne tranh thanh cong.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from amp.ml.predict import StaticPredictor  # noqa: E402
from amp.ml.robustness import MUTATIONS, evaluate_robustness, summarise  # noqa: E402

DEFAULT_MODEL = REPO / "models" / "static_pe.joblib"
MAX_SAMPLE_BYTES = 20 * 1024 * 1024


def load_samples(directory: Path, limit: int) -> dict[str, bytes]:
    samples: dict[str, bytes] = {}
    for path in sorted(directory.rglob("*")):
        if len(samples) >= limit:
            break
        if not path.is_file() or path.stat().st_size > MAX_SAMPLE_BYTES:
            continue
        data = path.read_bytes()
        if data[:2] == b"MZ":
            samples[path.name] = data
    return samples


def synthetic_samples() -> dict[str, bytes]:
    """Mau PE tu sinh - dung khi chua co kho mau that, chi de chay thu."""
    sys.path.insert(0, str(REPO))
    from tests.fixtures.minipe import build_mini_pe

    return {
        "packed_like": build_mini_pe(
            sections=((".text", bytes(range(256)) * 16), ("UPX1", bytes(range(256)) * 8)),
            dll_characteristics=0x0000, checksum=0, major_linker=6,
        ),
        "plain": build_mini_pe(),
        "hardened": build_mini_pe(dll_characteristics=0x8160, checksum=123456),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Kiem tra do ben truoc ne tranh")
    parser.add_argument("--samples-dir", type=Path)
    parser.add_argument("--self-test", action="store_true",
                        help="dung mau PE tu sinh thay vi doc tu thu muc")
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    parser.add_argument("--limit", type=int, default=50)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        samples = synthetic_samples()
    elif args.samples_dir:
        samples = load_samples(args.samples_dir, args.limit)
    else:
        parser.error("Can --samples-dir hoac --self-test")

    if not samples:
        print("Khong tim thay file PE nao.", file=sys.stderr)
        return 1

    predictor = StaticPredictor(args.model)
    if not predictor.available:
        print(f"Chua co mo hinh {args.model} - chay 'make train-static' truoc.",
              file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="amp-adv-") as tmp:
        rows = evaluate_robustness(predictor, samples, Path(tmp))
    summary = summarise(rows)

    if args.json:
        print(json.dumps(
            {"samples": len(samples), "summary": summary,
             "rows": [vars(r) | {"drop": r.drop} for r in rows]},
            indent=2, ensure_ascii=False,
        ))
        return 0

    descriptions = {m.name: m.description for m in MUTATIONS}
    print(f"\nDo ben cua mo hinh tinh tren {len(samples)} mau PE\n")
    print(f"  {'phep bien doi':<18} {'diem tut TB':>12} {'tut nhieu nhat':>15} {'lat nhan':>10}")
    print("  " + "-" * 58)
    for name, stats in summary.items():
        print(f"  {name:<18} {stats['mean_drop']:>12.3f} "
              f"{stats['max_drop']:>15.3f} {stats['flipped']:>10d}")
    print()
    for name, stats in summary.items():
        if stats["flipped"]:
            print(f"  CANH BAO: '{descriptions[name]}' da lat nhan "
                  f"{stats['flipped']} mau tu doc hai sang sach.")
    worst = max(summary.items(), key=lambda kv: kv[1]["mean_drop"], default=None)
    if worst:
        print(f"\n  Thu doan hieu qua nhat: {worst[0]} "
              f"({descriptions[worst[0]]}) - diem tut trung binh "
              f"{worst[1]['mean_drop']:.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
