"""Luu va nap mo hinh kem metadata.

Mo hinh **khong bao gio** duoc luu tran: luon di kem danh sach ten dac trung
va thong tin huan luyen. Luc nap, danh sach do duoc doi chieu voi schema hien
tai - neu lech, nap that bai ngay thay vi du doan sai trong im lang.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence


class ModelLoadError(RuntimeError):
    """Khong nap duoc mo hinh (thieu file, lech schema, thieu thu vien)."""


@dataclass(frozen=True, slots=True)
class ModelBundle:
    """Mot mo hinh da huan luyen cung moi thu can de dung lai dung cach."""

    model: Any
    feature_names: tuple[str, ...]
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def predict_proba(self, vector: Sequence[float]) -> float:
        """Xac suat mau la ma doc (lop 1)."""
        probabilities = self.model.predict_proba([list(vector)])[0]
        return float(probabilities[1]) if len(probabilities) > 1 else float(probabilities[0])


def save_bundle(bundle: ModelBundle, path: Path | str) -> Path:
    import joblib

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": bundle.model,
            "feature_names": list(bundle.feature_names),
            "metadata": dict(bundle.metadata),
        },
        target,
        compress=3,
    )
    return target


def load_bundle(path: Path | str, expected_features: Sequence[str] | None = None) -> ModelBundle:
    source = Path(path)
    if not source.is_file():
        raise ModelLoadError(f"Khong tim thay file mo hinh: {source}")
    try:
        import joblib

        payload = joblib.load(source)
    except ImportError as exc:  # pragma: no cover
        raise ModelLoadError("Chua cai joblib/scikit-learn (pip install -r requirements-ml.txt)") from exc
    except Exception as exc:
        raise ModelLoadError(f"Khong doc duoc mo hinh {source}: {exc}") from exc

    if not isinstance(payload, Mapping) or "model" not in payload:
        raise ModelLoadError(f"File mo hinh {source} sai dinh dang")

    feature_names = tuple(payload.get("feature_names") or ())
    if expected_features is not None and feature_names != tuple(expected_features):
        raise ModelLoadError(
            f"Mo hinh {source.name} duoc huan luyen voi {len(feature_names)} dac trung "
            f"khac voi schema hien tai ({len(tuple(expected_features))}). "
            "Hay huan luyen lai: python -m amp.ml.train_static ..."
        )
    return ModelBundle(
        model=payload["model"],
        feature_names=feature_names,
        metadata=dict(payload.get("metadata") or {}),
    )
