"""Hieu chinh xac suat va chon nguong theo ty le bao dong gia mong muon.

Hai van de cua mo hinh "tho" ma bao cao do an nao cung nen xu ly:

1. **Xac suat khong dang tin.** ``RandomForest.predict_proba`` tra ve ty le
   phieu bau cua cay, khong phai xac suat that. Mo hinh noi "0.80" khong co
   nghia la "80 trong 100 mau nhu the nay la ma doc". Vay thi nguong 0.80
   trong cau hinh khong co y nghia dinh luong.

2. **Nguong chon theo cam tinh.** 0.80 / 0.45 la hai con so dat tay - dung
   lai van de ma ca he thong dang co gang thoat ra. Voi mot gateway, dieu
   thuc su can rang buoc la: *chan nham bao nhieu phan tram file lanh tinh
   thi con chap nhan duoc?* Tu rang buoc do moi suy nguoc ra nguong.

Module nay giai quyet ca hai: hieu chinh bang Platt scaling / isotonic, roi
chon nguong tai muc FPR muc tieu.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

#: Cac muc ty le bao dong gia (false positive rate) thuong dung cho gateway.
DEFAULT_TARGET_FPRS = (0.001, 0.005, 0.01, 0.05)

#: So fold dung de chon phuong phap hieu chinh.
CALIBRATION_SELECTION_FOLDS = 5

#: Muc AUC toi da duoc phep danh doi de lay xac suat chuan hon.
MAX_AUC_SACRIFICE = 0.002


@dataclass(frozen=True, slots=True)
class ThresholdChoice:
    """Mot lua chon nguong kem hau qua di theo no."""

    target_fpr: float
    threshold: float
    actual_fpr: float
    recall: float          # ty le ma doc bat duoc o nguong nay
    precision: float


def threshold_at_fpr(
    y_true: Sequence[int], scores: Sequence[float], target_fpr: float
) -> ThresholdChoice:
    """Tim nguong thap nhat ma ty le bao dong gia khong vuot ``target_fpr``.

    Chon nguong THAP nhat thoa man rang buoc vi nguong cang thap thi bat duoc
    cang nhieu ma doc; ta chi bi chan tren boi so file lanh tinh duoc phep
    chan nham.
    """
    import numpy as np
    from sklearn.metrics import roc_curve

    y = np.asarray(y_true)
    s = np.asarray(scores, dtype=float)
    fpr, tpr, thresholds = roc_curve(y, s)

    allowed = fpr <= target_fpr
    index = int(np.max(np.nonzero(allowed))) if allowed.any() else 0
    threshold = float(thresholds[index])
    # roc_curve co the tra ve nguong +inf o diem dau tien.
    if not np.isfinite(threshold):
        threshold = 1.0

    predicted = (s >= threshold).astype(int)
    true_positive = int(((predicted == 1) & (y == 1)).sum())
    false_positive = int(((predicted == 1) & (y == 0)).sum())
    positives = int((y == 1).sum()) or 1
    negatives = int((y == 0).sum()) or 1

    return ThresholdChoice(
        target_fpr=target_fpr,
        threshold=threshold,
        actual_fpr=false_positive / negatives,
        recall=true_positive / positives,
        precision=true_positive / max(true_positive + false_positive, 1),
    )


def reliability_table(
    y_true: Sequence[int], scores: Sequence[float], bins: int = 10
) -> list[dict[str, float]]:
    """Bang do tin cay: trong nhom mau duoc cham ~p diem, thuc te bao nhieu la ma doc?

    Mo hinh hieu chinh tot thi ``mean_predicted`` gan bang ``observed``.
    Day la bang nen dua vao bao cao kem bieu do reliability curve.
    """
    import numpy as np

    y = np.asarray(y_true)
    s = np.asarray(scores, dtype=float)
    edges = np.linspace(0.0, 1.0, bins + 1)
    rows: list[dict[str, float]] = []
    for low, high in zip(edges[:-1], edges[1:]):
        mask = (s >= low) & (s < high if high < 1.0 else s <= 1.0)
        count = int(mask.sum())
        if count == 0:
            continue
        rows.append({
            "bin_low": float(low),
            "bin_high": float(high),
            "count": count,
            "mean_predicted": float(s[mask].mean()),
            "observed": float(y[mask].mean()),
        })
    return rows


def expected_calibration_error(
    y_true: Sequence[int], scores: Sequence[float], bins: int = 10
) -> float:
    """ECE: do lech trung binh co trong so giua xac suat du doan va thuc te."""
    rows = reliability_table(y_true, scores, bins)
    total = sum(row["count"] for row in rows) or 1
    return sum(
        row["count"] / total * abs(row["mean_predicted"] - row["observed"]) for row in rows
    )


def choose_calibration(model, x_calib, y_calib, random_state: int = 42) -> str:
    """Chon phuong phap hieu chinh bang DO DAC chu khong bang gia dinh.

    Ba lua chon duoc can nhac: ``isotonic``, ``sigmoid``, va ``none``
    (khong hieu chinh). Phai co ``none`` trong danh sach vi cau hoi dung la
    "CO NEN hieu chinh khong, va neu co thi kieu gi" - mot so mo hinh (nhu
    gradient boosting) von da kha chuan, hieu chinh them chi lam tang phuong
    sai.

    Isotonic manh hon nhung de qua khop khi tap hieu chinh nho; sigmoid
    (Platt) on dinh hon. Khong the biet truoc cai nao hop, nen ta do:
    k-fold ngay tren tap hieu chinh, khop o k-1 phan va do ECE o phan con lai,
    lay trung binh. Tap kiem thu khong bi dung den nen khong ro ri ket qua.

    Dung k-fold chu khong phai mot lan chia doi vi tap hieu chinh thuong chi
    vai tram mau - mot lan chia cho ket qua qua nhieu de tin.
    """
    import numpy as np
    from sklearn.model_selection import StratifiedKFold

    x = np.asarray(x_calib)
    y = np.asarray(y_calib)
    smallest_class = int(min((y == 0).sum(), (y == 1).sum()))
    folds = min(CALIBRATION_SELECTION_FOLDS, smallest_class)
    if folds < 2:
        return "sigmoid"

    splitter = StratifiedKFold(n_splits=folds, shuffle=True, random_state=random_state)
    from sklearn.metrics import roc_auc_score

    ece: dict[str, list[float]] = {"isotonic": [], "sigmoid": [], "none": []}
    auc: dict[str, list[float]] = {"isotonic": [], "sigmoid": [], "none": []}
    for fit_index, pick_index in splitter.split(x, y):
        for method in list(ece):
            try:
                if method == "none":
                    probabilities = model.predict_proba(x[pick_index])[:, 1]
                else:
                    probabilities = calibrate(
                        model, x[fit_index], y[fit_index], method=method
                    ).predict_proba(x[pick_index])[:, 1]
                ece[method].append(
                    expected_calibration_error(y[pick_index], probabilities)
                )
                auc[method].append(roc_auc_score(y[pick_index], probabilities))
            except Exception:  # pragma: no cover - mot phuong phap khong khop duoc
                continue

    mean_ece = {m: sum(v) / len(v) for m, v in ece.items() if v}
    mean_auc = {m: sum(v) / len(v) for m, v in auc.items() if v}
    if not mean_ece:
        return "sigmoid"

    # Hieu chinh KHONG duoc tra gia bang kha nang phan biet. Isotonic tren tap
    # hieu chinh nho sinh ham bac thang tho, nhieu mau rat khac nhau bi dua ve
    # cung mot gia tri - ECE co the dep hon nhung mo hinh mat do phan giai.
    # Vi vay loai bo truoc nhung phuong phap lam tut AUC qua nguong cho phep.
    baseline_auc = mean_auc.get("none", max(mean_auc.values(), default=0.0))
    eligible = {
        m: value
        for m, value in mean_ece.items()
        if mean_auc.get(m, 0.0) >= baseline_auc - MAX_AUC_SACRIFICE
    }
    return min(eligible or mean_ece, key=(eligible or mean_ece).get)


def calibrate(model, x_calib, y_calib, method: str = "isotonic"):
    """Hieu chinh xac suat. ``method="none"`` tra ve nguyen mo hinh goc."""
    if method == "none":
        return model
    return _calibrate_with(model, x_calib, y_calib, method)


def _calibrate_with(model, x_calib, y_calib, method: str):
    """Boc mo hinh bang CalibratedClassifierCV.

    Mo hinh goc KHONG duoc huan luyen lai; tang hieu chinh chi hoc anh xa tu
    diem tho sang xac suat, tren mot tap hieu chinh rieng biet.

    scikit-learn >= 1.6 lam viec do bang ``FrozenEstimator``; cac ban cu hon
    dung ``cv="prefit"``. Ho tro ca hai de repo chay duoc tren may lab co the
    cai ban sklearn cu hon.
    """
    from sklearn.calibration import CalibratedClassifierCV

    try:
        from sklearn.frozen import FrozenEstimator

        calibrated = CalibratedClassifierCV(FrozenEstimator(model), method=method)
    except ImportError:  # pragma: no cover - sklearn < 1.6
        calibrated = CalibratedClassifierCV(model, method=method, cv="prefit")
    calibrated.fit(x_calib, y_calib)
    return calibrated
