"""Giao dien dong lenh - quet mot file ma khong can dung qua proxy.

    python -m amp.cli scan mau.exe
    python -m amp.cli scan goi-nen.zip --password 'BiMat@2026'
    python -m amp.cli info

Huu ich khi demo va khi cham bai: thay duoc tung tang cham diem the nao.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from amp.config import Settings
from amp.models import AnalysisResult, Decision

ICONS = {
    Decision.ALLOW: "[CHO PHEP]",
    Decision.WARN: "[CANH BAO]",
    Decision.BLOCK: "[CHAN]",
    Decision.NEED_PASSWORD: "[CAN MAT KHAU]",
    Decision.ERROR: "[LOI]",
}


def _render(result: AnalysisResult) -> str:
    lines = [
        "",
        f"{ICONS.get(result.decision, '[?]')} {result.summary}",
        f"  Che do        : {'ML BAT' if result.ml_enabled else 'ML TAT (rule-based)'}",
        f"  Do tin cay    : {result.confidence:.1%}",
        f"  Tang quyet dinh: {result.deciding_stage.value if result.deciding_stage else '-'}",
    ]
    if result.artifact:
        lines.append(f"  File          : {result.artifact.filename}")
        lines.append(f"  SHA256        : {result.artifact.sha256}")
    if result.session_id:
        lines.append(f"  Ma phien      : {result.session_id}")
    lines.append("")
    lines.append("  Cac tang da cham diem:")
    for card in result.scores:
        state = "on " if card.enabled else "off"
        lines.append(f"   [{state}] {card.stage.value:<13} {card.label:<14} p={card.probability:.2f}")
        for reason in card.reasons:
            lines.append(f"          - {reason}")
    return "\n".join(lines)


def cmd_scan(args: argparse.Namespace) -> int:
    from amp.pipeline import build_pipeline

    settings = Settings.from_env()
    pipeline = build_pipeline(settings)
    path = Path(args.path)
    result = pipeline.analyse_download(path.read_bytes(), filename=path.name, url=str(path))

    if result.decision is Decision.NEED_PASSWORD and args.password:
        result = pipeline.resume_with_password(result.session_id or "", args.password)

    if args.json:
        print(json.dumps(
            {
                "decision": result.decision.value,
                "confidence": result.confidence,
                "summary": result.summary,
                "ml_enabled": result.ml_enabled,
                "sha256": result.artifact.sha256 if result.artifact else None,
                "reasons": list(result.reason_lines()),
            },
            indent=2, ensure_ascii=False,
        ))
    else:
        print(_render(result))
    return 1 if result.decision is Decision.BLOCK else 0


def cmd_info(_args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    print(f"Sandbox        : {settings.sandbox.backend} @ "
          f"{settings.sandbox.cape_url if settings.sandbox.backend == 'cape' else settings.sandbox.cuckoo_url}")
    print(f"Machine Learning: {'BAT' if settings.ml.enabled else 'TAT'}")
    if settings.ml.enabled:
        from amp.ml.predict import DynamicPredictor, StaticPredictor

        for label, predictor in (
            ("  - ML tinh", StaticPredictor(settings.ml.static_model_path)),
            ("  - ML dong", DynamicPredictor(settings.ml.dynamic_model_path)),
        ):
            meta = predictor.metadata
            status = "san sang" if predictor.available else "CHUA CO MODEL"
            extra = ""
            if meta:
                extra = (f" | {meta.get('model_type')} | acc={meta.get('accuracy', 0):.4f}"
                         f"{' | MO PHONG' if meta.get('synthetic') else ''}")
            print(f"{label}: {status}{extra}")
    print(f"MISP           : {settings.intel.misp_url or '(tat)'}")
    print(f"VirusTotal     : {'(bat)' if settings.intel.vt_api_key else '(tat)'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="amp", description="AMP Gateway - NT534")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="quet mot file")
    scan.add_argument("path")
    scan.add_argument("--password", help="mat khau giai nen neu file nen co khoa")
    scan.add_argument("--json", action="store_true", help="xuat ket qua dang JSON")
    scan.set_defaults(func=cmd_scan)

    info = sub.add_parser("info", help="xem cau hinh hien tai")
    info.set_defaults(func=cmd_info)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
