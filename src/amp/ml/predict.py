"""Suy luan luc chay - bao boc mo hinh de pipeline dung duoc an toan.

Nguyen tac: **mo hinh hong khong duoc lam sap gateway**. Thieu file model,
thieu scikit-learn, file PE loi... deu dan den mot ``ScoreCard`` bi danh dau
``enabled=False`` kem ly do, va pipeline tu dong quay ve dung bo luat.
"""

from __future__ import annotations

import logging
import warnings
from pathlib import Path

from amp.ml.features_dynamic import build_vector, extract_dynamic_features
from amp.ml.features_static import extract_static_features, features_to_vector
from amp.ml.model_store import ModelBundle, ModelLoadError, load_bundle
from amp.ml.schema import DYNAMIC_FEATURES, STATIC_FEATURES
from amp.models import FileArtifact, SandboxReport, ScoreCard, Stage

logger = logging.getLogger(__name__)

SYNTHETIC_WARNING = (
    "CANH BAO: mo hinh dong dang dung du lieu huan luyen mo phong "
    "(bootstrap) - chi dung de chay thu, can huan luyen lai tren bao cao that."
)


def _label_for(probability: float, block_threshold: float, warn_threshold: float) -> str:
    if probability >= block_threshold:
        return "malicious"
    if probability >= warn_threshold:
        return "suspicious"
    return "clean"


def _sklearn_version() -> str:
    try:
        import sklearn

        return sklearn.__version__
    except Exception:
        return "?"


class _BasePredictor:
    stage: Stage = Stage.ML_STATIC
    feature_names: tuple[str, ...] = ()

    def __init__(self, model_path: Path | str) -> None:
        self._path = Path(model_path)
        self._bundle: ModelBundle | None = None
        self._error: str | None = None
        try:
            # scikit-learn canh bao MOT LAN CHO MOI estimator ben trong mo hinh
            # khi ban huan luyen khac ban dang chay - mot mo hinh ensemble co
            # the de ra vai chuc dong giong het nhau, lut het dau ra cua lenh.
            # Gom lai thanh dung mot dong, van noi ro chenh lech phien ban chu
            # khong nuot di: chenh ban scikit-learn LA mot rui ro that.
            with warnings.catch_warnings(record=True) as bat_duoc:
                warnings.simplefilter("always")
                self._bundle = load_bundle(self._path, self.feature_names)
            lech = [w for w in bat_duoc
                    if type(w.message).__name__ == "InconsistentVersionWarning"]
            if lech:
                logger.warning(
                    "%s: mo hinh huan luyen bang scikit-learn %s, dang chay %s "
                    "(%d estimator). Hay doi chieu du doan truoc khi tin ket qua.",
                    self._path.name,
                    getattr(lech[0].message, "original_sklearn_version", "?"),
                    _sklearn_version(), len(lech))
            for w in bat_duoc:
                if w not in lech:                    # canh bao khac van phai thay
                    warnings.warn_explicit(w.message, w.category, w.filename, w.lineno)
        except ModelLoadError as exc:
            self._error = str(exc)

    @property
    def available(self) -> bool:
        return self._bundle is not None

    @property
    def metadata(self) -> dict:
        return dict(self._bundle.metadata) if self._bundle else {}

    def _unavailable_card(self) -> ScoreCard:
        return ScoreCard(
            stage=self.stage,
            probability=0.0,
            label="unavailable",
            reasons=(f"Mo hinh chua san sang: {self._error}",),
            enabled=False,
        )


class StaticPredictor(_BasePredictor):
    """Cham diem file PE truoc khi detonate (vai chuc mili giay)."""

    stage = Stage.ML_STATIC
    feature_names = STATIC_FEATURES

    def predict(
        self,
        artifact: FileArtifact,
        *,
        block_threshold: float = 0.8,
        warn_threshold: float = 0.45,
    ) -> ScoreCard:
        if self._bundle is None:
            return self._unavailable_card()

        features = extract_static_features(artifact.path)
        if features is None:
            return ScoreCard(
                stage=self.stage,
                probability=0.0,
                label="not_applicable",
                reasons=("Khong phai file PE hop le nen bo qua phan tich tinh.",),
                enabled=False,
            )
        probability = self._bundle.predict_proba(features_to_vector(features))
        label = _label_for(probability, block_threshold, warn_threshold)
        reasons = [
            f"ML tinh (PE header): xac suat ma doc {probability:.1%} -> {label}.",
        ]
        if features.get("sus_sections", 0) > 0:
            reasons.append(
                f"Co {int(features['sus_sections'])} section ten khong chuan."
            )
        if features.get("E_file", 0) >= 7.2:
            reasons.append(
                f"Entropy toan file {features['E_file']:.2f} - dau hieu bi dong goi/ma hoa."
            )
        return ScoreCard(
            stage=self.stage, probability=probability, label=label, reasons=tuple(reasons)
        )


class DynamicPredictor(_BasePredictor):
    """Cham diem tu bao cao sandbox - thay cho luat tay cua ban goc."""

    stage = Stage.ML_DYNAMIC
    #: None = chap nhan bat ky danh sach dac trung nao mo hinh mang theo.
    #: Tang dong co the duoc huan luyen tren nhieu tap khac nhau (bao cao CAPE
    #: cua lab, MalBehavD-V1...) voi bo dac trung khac nhau.
    feature_names = None

    def predict(
        self,
        report: SandboxReport,
        *,
        block_threshold: float = 0.8,
        warn_threshold: float = 0.45,
    ) -> ScoreCard:
        if self._bundle is None:
            return self._unavailable_card()

        from amp.ml.features_dynamic import extract_api_counts

        if not extract_api_counts(report):
            # Khong co loi goi API nao thi vector toan 0 - mot vung ma mo hinh
            # chua bao gio thay luc huan luyen. Ngoai suy o day cho ra con so
            # vo nghia, nen tu choi cham diem va de bo luat quyet dinh.
            return ScoreCard(
                stage=self.stage,
                probability=0.0,
                label="not_applicable",
                reasons=(
                    "Bao cao sandbox khong ghi nhan loi goi API nao nen tang ML "
                    "dong khong cham diem.",
                ),
                enabled=False,
            )

        features = extract_dynamic_features(report)
        # Dung dung danh sach dac trung ma mo hinh da hoc (co the gom ca cac
        # dac trung dang "api:<ten>"), thay vi mot schema cung.
        probability = self._bundle.predict_proba(
            build_vector(report, self._bundle.feature_names)
        )
        label = _label_for(probability, block_threshold, warn_threshold)
        reasons = [f"ML dong (hanh vi): xac suat ma doc {probability:.1%} -> {label}."]
        if features["has_injection_api"]:
            reasons.append("Goi API tiem ma vao tien trinh khac.")
        if features["has_persistence_regkey"]:
            reasons.append("Ghi khoa Registry de tu khoi dong cung Windows.")
        if features["has_credential_access"]:
            reasons.append("Truy cap kho mat khau/cookie cua trinh duyet.")
        if features["n_c2_indicators"]:
            reasons.append(
                f"CAPE boc tach duoc {int(features['n_c2_indicators'])} chi bao C2."
            )
        if self.metadata.get("synthetic"):
            reasons.append(SYNTHETIC_WARNING)
        return ScoreCard(
            stage=self.stage, probability=probability, label=label, reasons=tuple(reasons)
        )
