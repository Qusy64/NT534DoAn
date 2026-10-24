#!/usr/bin/env python3
"""Nghien cuu loai bo dac trung: bao nhieu phan cua 99% la THIEN LECH TAP DU LIEU?

    python scripts/ablation_static.py

Tap ClaMP ghep mau lanh tinh tu file he thong Windows (co chu ky, co version
info, da phan la DLL) voi mau doc hai tai tu kho malware (khong chu ky, da
phan la EXE). Mot mo hinh co the dat diem cao chi bang cach hoc "file nay co
duoc build tu te khong" - mot tinh chat ma ke tan cong gia mao trong vai phut.

Script nay huan luyen lai mo hinh sau khi bo di tung nhom dac trung "de doan"
va do xem diem tut bao nhieu. Diem tut cang nho nghia la phan con lai cua mo
hinh cang khong phu thuoc vao thien lech do.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from amp.ml.schema import STATIC_FEATURES  # noqa: E402

DEFAULT_DATASET = REPO / "data" / "raw" / "ClaMP_Integrated-5184.csv"

#: Cac nhom dac trung bi nghi la phan anh cach mau duoc THU THAP chu khong
#: phai hanh vi doc hai.
SUSPECT_GROUPS: dict[str, tuple[str, ...]] = {
    "co DLL (FH_char12)": ("FH_char12",),
    "co version info": ("fileinfo",),
    "CheckSum": ("CheckSum",),
    "co bao mat hien dai": tuple(f"OH_DLLchar{i}" for i in range(11)),
    "tat ca nhom tren": ("FH_char12", "fileinfo", "CheckSum")
    + tuple(f"OH_DLLchar{i}" for i in range(11)),
}


def evaluate(frame, features: list[str], random_state: int = 42) -> tuple[float, float]:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import train_test_split

    x = frame[features].astype(float).values
    y = frame["class"].astype(int).values
    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.2, random_state=random_state, stratify=y
    )
    model = RandomForestClassifier(
        n_estimators=200, random_state=random_state, n_jobs=-1, class_weight="balanced"
    ).fit(x_train, y_train)
    probabilities = model.predict_proba(x_test)[:, 1]
    accuracy = float(((probabilities >= 0.5).astype(int) == y_test).mean())
    return accuracy, float(roc_auc_score(y_test, probabilities))


def main() -> int:
    parser = argparse.ArgumentParser(description="Nghien cuu loai bo dac trung")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    args = parser.parse_args()

    if not args.dataset.is_file():
        print(f"Khong tim thay {args.dataset} - chay 'make dataset' truoc.", file=sys.stderr)
        return 1

    import pandas as pd

    frame = pd.read_csv(args.dataset)
    all_features = list(STATIC_FEATURES)
    base_accuracy, base_auc = evaluate(frame, all_features)

    print(f"\nNghien cuu loai bo dac trung tren {len(frame)} mau ClaMP\n")
    print(f"  {'bo dac trung':<30} {'so dac trung':>13} {'accuracy':>10} {'AUC':>8} {'tut':>8}")
    print("  " + "-" * 73)
    print(f"  {'day du':<30} {len(all_features):>13} {base_accuracy:>10.4f} "
          f"{base_auc:>8.4f} {'-':>8}")

    for name, group in SUSPECT_GROUPS.items():
        kept = [f for f in all_features if f not in set(group)]
        accuracy, auc = evaluate(frame, kept)
        print(f"  {'bo ' + name:<30} {len(kept):>13} {accuracy:>10.4f} "
              f"{auc:>8.4f} {base_accuracy - accuracy:>+8.4f}")

    # Chieu nguoc lai: CHI dung cac dac trung bi nghi.
    suspects = [f for f in all_features if f in set(SUSPECT_GROUPS["tat ca nhom tren"])]
    accuracy, auc = evaluate(frame, suspects)
    print("  " + "-" * 73)
    print(f"  {'CHI dung cac nhom bi nghi':<30} {len(suspects):>13} {accuracy:>10.4f} "
          f"{auc:>8.4f}")
    print(
        f"\n  Doc the nao: neu bo het cac nhom bi nghi ma diem van cao, phan con lai\n"
        f"  cua mo hinh dang hoc tin hieu that. Nguoc lai, neu CHI dung cac nhom bi\n"
        f"  nghi ma da dat {accuracy:.1%} thi phan lon con so trong bao cao den tu\n"
        f"  cach tap du lieu duoc thu thap, khong phai tu nang luc phat hien."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
