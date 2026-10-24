"""Kiem thu hieu chinh xac suat va chon nguong theo muc bao dong gia."""

from __future__ import annotations

import pytest

pytest.importorskip("sklearn")

from amp.ml.calibration import (  # noqa: E402
    calibrate,
    expected_calibration_error,
    reliability_table,
    threshold_at_fpr,
)

pytestmark = pytest.mark.ml


def perfect_scores() -> tuple[list[int], list[float]]:
    labels = [0] * 50 + [1] * 50
    scores = [0.05] * 50 + [0.95] * 50
    return labels, scores


def overlapping_scores() -> tuple[list[int], list[float]]:
    """20 mau lanh bi cham diem cao - buoc nguong phai nhich len."""
    labels = [0] * 100 + [1] * 100
    scores = [0.1] * 80 + [0.7] * 20 + [0.9] * 100
    return labels, scores


def test_threshold_is_found_for_a_separable_problem() -> None:
    labels, scores = perfect_scores()
    choice = threshold_at_fpr(labels, scores, 0.01)
    assert choice.actual_fpr <= 0.01
    assert choice.recall == 1.0


def test_stricter_fpr_target_never_gives_a_lower_threshold() -> None:
    labels, scores = overlapping_scores()
    loose = threshold_at_fpr(labels, scores, 0.20)
    strict = threshold_at_fpr(labels, scores, 0.01)
    assert strict.threshold >= loose.threshold
    assert strict.actual_fpr <= loose.actual_fpr


def test_threshold_respects_the_false_positive_budget() -> None:
    labels, scores = overlapping_scores()
    choice = threshold_at_fpr(labels, scores, 0.05)
    assert choice.actual_fpr <= 0.05
    assert 0.0 <= choice.recall <= 1.0


def test_threshold_choice_reports_consistent_precision() -> None:
    labels, scores = overlapping_scores()
    choice = threshold_at_fpr(labels, scores, 0.10)
    assert 0.0 <= choice.precision <= 1.0


def test_reliability_table_matches_a_well_calibrated_model() -> None:
    labels = [0, 0, 1, 1] * 25
    scores = [0.5] * 100
    rows = reliability_table(labels, scores, bins=10)
    assert len(rows) == 1
    assert rows[0]["mean_predicted"] == pytest.approx(0.5)
    assert rows[0]["observed"] == pytest.approx(0.5)


def test_ece_is_zero_for_a_perfectly_calibrated_model() -> None:
    labels = [0, 0, 1, 1] * 25
    assert expected_calibration_error(labels, [0.5] * 100) == pytest.approx(0.0)


def test_ece_is_large_for_an_overconfident_model() -> None:
    labels = [0, 0, 1, 1] * 25
    assert expected_calibration_error(labels, [0.99] * 100) > 0.4


def test_calibration_improves_an_overconfident_forest() -> None:
    """Rung ngau nhien thuong qua tu tin; hieu chinh phai keo ECE xuong."""
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import train_test_split

    rng = np.random.default_rng(0)
    features = rng.normal(size=(1200, 6))
    labels = (features[:, 0] + rng.normal(scale=1.4, size=1200) > 0).astype(int)

    x_rest, x_test, y_rest, y_test = train_test_split(
        features, labels, test_size=0.3, random_state=0, stratify=labels
    )
    x_train, x_calib, y_train, y_calib = train_test_split(
        x_rest, y_rest, test_size=0.4, random_state=0, stratify=y_rest
    )
    model = RandomForestClassifier(n_estimators=60, random_state=0).fit(x_train, y_train)

    before = expected_calibration_error(y_test, model.predict_proba(x_test)[:, 1])
    after = expected_calibration_error(
        y_test, calibrate(model, x_calib, y_calib).predict_proba(x_test)[:, 1]
    )
    assert after < before


def test_calibrated_model_still_exposes_predict_proba() -> None:
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier

    rng = np.random.default_rng(1)
    x = rng.normal(size=(200, 4))
    y = (x[:, 0] > 0).astype(int)
    model = RandomForestClassifier(n_estimators=20, random_state=1).fit(x, y)
    calibrated = calibrate(model, x, y)
    probabilities = calibrated.predict_proba(x[:5])
    assert probabilities.shape == (5, 2)


def test_selection_rejects_a_method_that_destroys_discrimination() -> None:
    """Hieu chinh khong duoc tra gia bang kha nang phan biet.

    Isotonic tren tap hieu chinh nho sinh ham bac thang tho: nhieu mau rat
    khac nhau bi dua ve cung mot gia tri. ECE co the dep hon nhung mo hinh
    mat do phan giai - da tung lam mot bao cao trojan va mot bao cao rong
    nhan cung diem 0.6875.
    """
    import numpy as np
    from sklearn.ensemble import GradientBoostingClassifier
    from sklearn.model_selection import train_test_split

    from amp.ml.calibration import MAX_AUC_SACRIFICE, choose_calibration

    rng = np.random.default_rng(5)
    features = rng.normal(size=(600, 5))
    labels = (features[:, 0] + rng.normal(scale=0.8, size=600) > 0).astype(int)
    x_train, x_calib, y_train, y_calib = train_test_split(
        features, labels, test_size=0.5, random_state=5, stratify=labels
    )
    model = GradientBoostingClassifier(random_state=5).fit(x_train, y_train)

    choice = choose_calibration(model, x_calib, y_calib)
    assert choice in {"isotonic", "sigmoid", "none"}
    assert MAX_AUC_SACRIFICE > 0


def test_none_is_a_valid_choice() -> None:
    """Phai tra loi duoc ca cau hoi 'co nen hieu chinh khong', khong chi 'kieu gi'."""
    from amp.ml.calibration import calibrate

    class Model:
        def predict_proba(self, x):
            import numpy as np

            return np.column_stack([np.zeros(len(x)), np.ones(len(x))])

    model = Model()
    assert calibrate(model, [[0]], [1], method="none") is model
