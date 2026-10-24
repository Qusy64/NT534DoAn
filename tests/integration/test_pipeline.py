"""Kiem thu pipeline dau-cuoi voi sandbox/intel gia lap.

Day la noi chung minh ba cai tien hoat dong cung nhau, va - quan trong nhat -
rang cung mot pipeline chay dung o ca hai che do ML bat va ML tat.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from amp.archive.quarantine import QuarantineStore
from amp.config import ArchiveConfig, MLConfig, Settings
from amp.models import Decision, SandboxReport, Stage
from amp.pipeline import AnalysisPipeline
from amp.verdict.rules import RuleBasedEngine

pytestmark = pytest.mark.integration


class FakeSandbox:
    """Sandbox gia: tra ve bao cao da dinh truoc, dem so lan duoc goi."""

    name = "cape"

    def __init__(self, report: SandboxReport | None = None, error: Exception | None = None) -> None:
        self._report = report or SandboxReport(backend="cape", task_id=1)
        self._error = error
        self.submissions: list[tuple[str, str | None]] = []

    def submit(self, sample, archive_password=None):
        self.submissions.append((str(sample), archive_password))
        return 1

    def wait_for_report(self, task_id):
        return self._report

    def analyze(self, sample, archive_password=None):
        self.submissions.append((str(sample), archive_password))
        if self._error:
            raise self._error
        return self._report


class FakeIntel:
    def __init__(self, name: str, hit_hashes: set[str] | None = None) -> None:
        self.name = name
        self._hits = hit_hashes or set()

    def lookup(self, sha256: str):
        from amp.models import IntelVerdict

        hit = sha256 in self._hits
        return IntelVerdict(
            source=self.name, hit=hit, score=1.0 if hit else 0.0,
            detail="trung IOC" if hit else "khong trung",
        )


def make_settings(tmp_path: Path, **ml_kwargs) -> Settings:
    return Settings(
        ml=MLConfig(**ml_kwargs),
        archive=ArchiveConfig(
            quarantine_dir=tmp_path / "q",
            extract_dir=tmp_path / "x",
            session_ttl=900,
            default_passwords=("infected",),
        ),
    )


def make_pipeline(tmp_path: Path, sandbox=None, intel=(), engine=None, **ml_kwargs):
    settings = make_settings(tmp_path, **ml_kwargs)
    return AnalysisPipeline(
        settings=settings,
        sandbox=sandbox or FakeSandbox(),
        engine=engine or RuleBasedEngine(),
        intel_sources=intel,
        quarantine=QuarantineStore(settings.archive.quarantine_dir, settings.archive.session_ttl),
    )


def malicious_report() -> SandboxReport:
    return SandboxReport(
        backend="cape", task_id=7, score=9.1,
        signatures=({"name": "injection", "description": "tiem ma", "severity": 3},),
        ttps=("T1055",), malware_families=("RedLine",), c2_indicators=("1.2.3.4:80",),
    )


def encrypted_zip_bytes(tmp_path: Path, password: str, name: str = "payload.exe") -> bytes:
    import subprocess

    work = tmp_path / "mk"
    work.mkdir(exist_ok=True)
    (work / name).write_bytes(b"MZ" + b"payload" * 30)
    archive = work / "secret.zip"
    archive.unlink(missing_ok=True)
    subprocess.run(
        ["zip", "-j", "-P", password, str(archive), str(work / name)],
        check=True, capture_output=True,
    )
    return archive.read_bytes()


# ------------------------------------------------------------------ file thuong
def test_clean_file_is_allowed(tmp_path: Path) -> None:
    pipeline = make_pipeline(tmp_path)
    result = pipeline.analyse_download(b"noi dung sach", "report.pdf")
    assert result.decision is Decision.ALLOW
    assert result.ml_enabled is False


def test_malicious_report_blocks(tmp_path: Path) -> None:
    pipeline = make_pipeline(tmp_path, sandbox=FakeSandbox(malicious_report()))
    result = pipeline.analyse_download(b"MZ fake", "setup.exe")
    assert result.decision is Decision.BLOCK
    assert any("RedLine" in line for line in result.reason_lines())


def test_intel_hit_short_circuits_the_sandbox(tmp_path: Path) -> None:
    import hashlib

    content = b"mau da biet"
    sha = hashlib.sha256(content).hexdigest()
    sandbox = FakeSandbox()
    pipeline = make_pipeline(tmp_path, sandbox=sandbox, intel=(FakeIntel("MISP", {sha}),))
    result = pipeline.analyse_download(content, "known.exe")
    assert result.decision is Decision.BLOCK
    assert result.deciding_stage is Stage.THREAT_INTEL
    assert sandbox.submissions == []          # khong ton 3 phut detonate


def test_sandbox_failure_does_not_crash_the_gateway(tmp_path: Path) -> None:
    pipeline = make_pipeline(tmp_path, sandbox=FakeSandbox(error=ConnectionError("CAPE chet")))
    result = pipeline.analyse_download(b"abc", "x.bin")
    assert result.decision in {Decision.ALLOW, Decision.WARN}
    assert any("Sandbox khong tra ve" in line for line in
               [r for card in result.scores for r in card.reasons])


# --------------------------------------------------------- archive khong mat khau
def test_plain_zip_is_extracted_and_scanned(tmp_path: Path) -> None:
    blob = tmp_path / "p.zip"
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("inner.exe", b"MZ inner")
    sandbox = FakeSandbox(malicious_report())
    pipeline = make_pipeline(tmp_path, sandbox=sandbox)
    result = pipeline.analyse_download(blob.read_bytes(), "p.zip")
    assert result.decision is Decision.BLOCK
    assert result.artifact.filename == "inner.exe"


def test_zip_slip_archive_is_blocked_without_sandbox(tmp_path: Path) -> None:
    blob = tmp_path / "evil.zip"
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("../../etc/pwned", "x")
    sandbox = FakeSandbox()
    pipeline = make_pipeline(tmp_path, sandbox=sandbox)
    result = pipeline.analyse_download(blob.read_bytes(), "evil.zip")
    assert result.decision is Decision.BLOCK
    assert result.deciding_stage is Stage.ARCHIVE
    assert sandbox.submissions == []


# ----------------------------------------------------- CAI TIEN 2: zip co mat khau
def test_encrypted_zip_asks_for_password(tmp_path: Path) -> None:
    pipeline = make_pipeline(tmp_path)
    result = pipeline.analyse_download(encrypted_zip_bytes(tmp_path, "BiMat123"), "secret.zip")
    assert result.decision is Decision.NEED_PASSWORD
    assert result.session_id
    assert "nhap mat khau" in result.summary.lower()


def test_known_default_password_is_tried_automatically(tmp_path: Path) -> None:
    """Mau malware thuong duoc nen voi mat khau 'infected' - khong can hoi."""
    sandbox = FakeSandbox(malicious_report())
    pipeline = make_pipeline(tmp_path, sandbox=sandbox)
    result = pipeline.analyse_download(encrypted_zip_bytes(tmp_path, "infected"), "sample.zip")
    assert result.decision is Decision.BLOCK
    assert sandbox.submissions


def test_correct_password_unlocks_and_analyses(tmp_path: Path) -> None:
    sandbox = FakeSandbox(malicious_report())
    pipeline = make_pipeline(tmp_path, sandbox=sandbox)
    first = pipeline.analyse_download(encrypted_zip_bytes(tmp_path, "BiMat123"), "secret.zip")
    second = pipeline.resume_with_password(first.session_id, "BiMat123")
    assert second.decision is Decision.BLOCK
    assert sandbox.submissions[0][1] == "BiMat123"   # mat khau duoc chuyen tiep sang CAPE


def test_wrong_password_asks_again_with_remaining_attempts(tmp_path: Path) -> None:
    pipeline = make_pipeline(tmp_path)
    first = pipeline.analyse_download(encrypted_zip_bytes(tmp_path, "BiMat123"), "secret.zip")
    second = pipeline.resume_with_password(first.session_id, "sai-roi")
    assert second.decision is Decision.NEED_PASSWORD
    assert "Con 4 lan thu" in second.summary


def test_too_many_wrong_passwords_blocks(tmp_path: Path) -> None:
    pipeline = make_pipeline(tmp_path)
    first = pipeline.analyse_download(encrypted_zip_bytes(tmp_path, "BiMat123"), "secret.zip")
    for _ in range(5):
        pipeline.resume_with_password(first.session_id, "sai")
    final = pipeline.resume_with_password(first.session_id, "sai")
    assert final.decision is Decision.BLOCK


def test_unknown_session_reports_expiry(tmp_path: Path) -> None:
    result = make_pipeline(tmp_path).resume_with_password("khong-co-phien-nay", "x")
    assert result.decision is Decision.ERROR
    assert "het han" in result.summary


def test_quarantine_is_cleaned_after_successful_unlock(tmp_path: Path) -> None:
    pipeline = make_pipeline(tmp_path)
    first = pipeline.analyse_download(encrypted_zip_bytes(tmp_path, "BiMat123"), "secret.zip")
    pipeline.resume_with_password(first.session_id, "BiMat123")
    assert pipeline.quarantine.get(first.session_id) is None


# ------------------------------------------------------- CAI TIEN 3: cong tac ML
def test_same_pipeline_runs_with_ml_engine(tmp_path: Path) -> None:
    from amp.verdict.ml_engine import MLVerdictEngine
    from tests.unit.test_verdict_ml import FakePredictor

    settings = make_settings(tmp_path, enabled=True)
    engine = MLVerdictEngine(
        settings,
        static=FakePredictor(Stage.ML_STATIC, 0.90),
        dynamic=FakePredictor(Stage.ML_DYNAMIC, 0.97),
    )
    pipeline = make_pipeline(tmp_path, sandbox=FakeSandbox(), engine=engine, enabled=True)
    result = pipeline.analyse_download(b"MZ test", "a.exe")
    assert result.ml_enabled is True
    # Hop nhat: 0.35*0.90 + 0.65*0.97 = 0.9455 >= nguong chan 0.80
    assert result.decision is Decision.BLOCK
    assert result.confidence == pytest.approx(0.9455)
    assert any(card.stage is Stage.ML_DYNAMIC for card in result.scores)


def test_fusion_can_land_in_the_warning_zone(tmp_path: Path) -> None:
    """Mo hinh tinh noi 'sach', mo hinh dong noi 'doc hai' -> canh bao, khong chan."""
    from amp.verdict.ml_engine import MLVerdictEngine
    from tests.unit.test_verdict_ml import FakePredictor

    settings = make_settings(tmp_path, enabled=True)
    engine = MLVerdictEngine(
        settings,
        static=FakePredictor(Stage.ML_STATIC, 0.20),
        dynamic=FakePredictor(Stage.ML_DYNAMIC, 0.97),
    )
    pipeline = make_pipeline(tmp_path, sandbox=FakeSandbox(), engine=engine, enabled=True)
    result = pipeline.analyse_download(b"MZ test", "a.exe")
    assert result.decision is Decision.WARN
    assert result.confidence == pytest.approx(0.7005)


def test_ml_fastpath_skips_the_sandbox(tmp_path: Path) -> None:
    from amp.verdict.ml_engine import MLVerdictEngine
    from tests.unit.test_verdict_ml import FakePredictor

    settings = make_settings(tmp_path, enabled=True, static_fastpath=True,
                             static_fastpath_threshold=0.9)
    engine = MLVerdictEngine(
        settings,
        static=FakePredictor(Stage.ML_STATIC, 0.99),
        dynamic=FakePredictor(Stage.ML_DYNAMIC, 0.0),
    )
    sandbox = FakeSandbox()
    pipeline = make_pipeline(tmp_path, sandbox=sandbox, engine=engine, enabled=True,
                             static_fastpath=True, static_fastpath_threshold=0.9)
    result = pipeline.analyse_download(b"MZ test", "a.exe")
    assert sandbox.submissions == []
    assert result.decision is Decision.BLOCK


def test_rule_mode_and_ml_mode_agree_on_an_obvious_sample(tmp_path: Path) -> None:
    """Cung mot mau ro rang doc hai phai bi chan o ca hai che do."""
    from amp.verdict.ml_engine import MLVerdictEngine
    from tests.unit.test_verdict_ml import FakePredictor

    report = malicious_report()
    rule_result = make_pipeline(tmp_path / "a", sandbox=FakeSandbox(report)).analyse_download(
        b"MZ", "x.exe"
    )
    settings = make_settings(tmp_path / "b", enabled=True)
    engine = MLVerdictEngine(
        settings,
        static=FakePredictor(Stage.ML_STATIC, 0.9),
        dynamic=FakePredictor(Stage.ML_DYNAMIC, 0.9),
    )
    ml_result = make_pipeline(
        tmp_path / "b", sandbox=FakeSandbox(report), engine=engine, enabled=True
    ).analyse_download(b"MZ", "x.exe")
    assert rule_result.decision is ml_result.decision is Decision.BLOCK


def test_unreadable_archive_is_flagged_unscannable_not_allowed(tmp_path: Path) -> None:
    """Goi nen khong cho ra file nao phai bi canh bao, khong duoc cho qua im lang.

    Day la chinh sach "unscannable file" cua cac Secure Web Gateway thuong mai:
    khong nhin duoc ben trong thi khong duoc mac nhien tin tuong.
    """
    pipeline = make_pipeline(tmp_path)
    broken_rar = b"Rar!\x1a\x07\x01\x00" + b"\x00" * 64
    result = pipeline.analyse_download(broken_rar, "hong.rar")
    assert result.decision is Decision.WARN
    assert result.deciding_stage is Stage.ARCHIVE
    assert any("khong cho ra file nao" in line for line in result.reason_lines())


def test_empty_zip_is_also_flagged_unscannable(tmp_path: Path) -> None:
    blob = tmp_path / "empty.zip"
    with zipfile.ZipFile(blob, "w"):
        pass
    result = make_pipeline(tmp_path).analyse_download(blob.read_bytes(), "empty.zip")
    assert result.decision is Decision.WARN


# ------------------------------------------ goi nen long nhau (nested archives)
def nested_zip(tmp_path: Path, inner_bytes: bytes, inner_name: str = "payload.exe") -> bytes:
    """Tao zip chua mot zip chua mot file."""
    work = tmp_path / "nest"
    work.mkdir(parents=True, exist_ok=True)
    inner = work / "inner.zip"
    with zipfile.ZipFile(inner, "w") as zf:
        zf.writestr(inner_name, inner_bytes)
    outer = work / "outer.zip"
    with zipfile.ZipFile(outer, "w") as zf:
        zf.writestr("inner.zip", inner.read_bytes())
    return outer.read_bytes()


def test_zip_inside_zip_is_unpacked_and_scanned(tmp_path: Path) -> None:
    """Hoi quy: AMP_MAX_NESTED_DEPTH tung la cau hinh chet - zip long zip
    duoc coi nhu mot file nhi phan va payload that khong he bi quet."""
    sandbox = FakeSandbox(malicious_report())
    pipeline = make_pipeline(tmp_path, sandbox=sandbox)
    result = pipeline.analyse_download(nested_zip(tmp_path, b"MZ payload"), "outer.zip")
    assert result.decision is Decision.BLOCK
    assert result.artifact.filename == "payload.exe"
    assert result.artifact.depth == 2


def test_nesting_beyond_the_limit_is_flagged(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    settings = Settings(
        ml=settings.ml,
        archive=ArchiveConfig(
            quarantine_dir=settings.archive.quarantine_dir,
            extract_dir=settings.archive.extract_dir,
            max_nested_depth=1,
            default_passwords=(),
        ),
    )
    pipeline = AnalysisPipeline(
        settings=settings, sandbox=FakeSandbox(), engine=RuleBasedEngine(),
        quarantine=QuarantineStore(settings.archive.quarantine_dir, 900),
    )
    result = pipeline.analyse_download(nested_zip(tmp_path, b"MZ payload"), "outer.zip")
    assert result.decision is Decision.WARN
    assert any("vuot gioi han" in line for line in result.reason_lines())


def test_encrypted_archive_inside_a_plain_archive_is_flagged(tmp_path: Path) -> None:
    work = tmp_path / "mixed"
    work.mkdir(parents=True, exist_ok=True)
    inner = encrypted_zip_bytes(tmp_path, "KhongAiBiet")
    outer = work / "outer.zip"
    with zipfile.ZipFile(outer, "w") as zf:
        zf.writestr("locked.zip", inner)
    result = make_pipeline(tmp_path).analyse_download(outer.read_bytes(), "outer.zip")
    assert result.decision is Decision.WARN
    assert any("mat khau rieng" in line for line in result.reason_lines())


# -------------------------------- chinh sach khi KHONG quet duoc (fail-closed)
def pipeline_with_policy(tmp_path: Path, policy: str) -> AnalysisPipeline:
    base = make_settings(tmp_path)
    settings = Settings(
        ml=base.ml, archive=base.archive, unlock_host=base.unlock_host,
        on_scan_error=policy,
    )
    return AnalysisPipeline(
        settings=settings,
        sandbox=FakeSandbox(error=ConnectionError("CAPE chet")),
        engine=RuleBasedEngine(),
        quarantine=QuarantineStore(settings.archive.quarantine_dir, 900),
    )


def test_dead_sandbox_warns_by_default(tmp_path: Path) -> None:
    """Hoi quy: sandbox chet tung co nghia la MOI file la deu duoc cho qua -
    ke tan cong chi can lam sandbox ban/chet la bypass ca he thong."""
    result = pipeline_with_policy(tmp_path, "warn").analyse_download(b"MZ la", "x.exe")
    assert result.decision is Decision.WARN
    assert result.deciding_stage is Stage.SANDBOX
    assert any("AMP_ON_SCAN_ERROR=warn" in line for line in result.reason_lines())


def test_dead_sandbox_can_be_configured_to_block(tmp_path: Path) -> None:
    result = pipeline_with_policy(tmp_path, "block").analyse_download(b"MZ la", "x.exe")
    assert result.decision is Decision.BLOCK


def test_dead_sandbox_can_be_configured_to_allow(tmp_path: Path) -> None:
    """Che do doi chieu voi he thong cu - khong khuyen nghi dung that."""
    result = pipeline_with_policy(tmp_path, "allow").analyse_download(b"MZ la", "x.exe")
    assert result.decision is Decision.ALLOW


def test_invalid_policy_falls_back_to_warn_not_allow(tmp_path: Path) -> None:
    """Cau hinh sai chinh ta khong duoc im lang bien thanh 'cho qua tat ca'."""
    assert Settings.from_env({"AMP_ON_SCAN_ERROR": "khong-biet"}).on_scan_error == "warn"
    assert Settings.from_env({}).on_scan_error == "warn"


def test_scan_error_policy_does_not_override_a_real_detection(tmp_path: Path) -> None:
    """Sandbox chet nhung threat intel da trung -> van phai la BLOCK."""
    import hashlib

    content = b"mau da biet"
    sha = hashlib.sha256(content).hexdigest()
    base = make_settings(tmp_path)
    settings = Settings(ml=base.ml, archive=base.archive, on_scan_error="warn")
    pipeline = AnalysisPipeline(
        settings=settings,
        sandbox=FakeSandbox(error=ConnectionError("chet")),
        engine=RuleBasedEngine(),
        intel_sources=(FakeIntel("MISP", {sha}),),
        quarantine=QuarantineStore(settings.archive.quarantine_dir, 900),
    )
    assert pipeline.analyse_download(content, "x.exe").decision is Decision.BLOCK
