"""Bo dieu phoi: ghep tat ca cac tang thanh mot luong phan tich.

    byte tai ve
        -> doc header archive
        -> (neu co mat khau) giu lai + hoi nguoi dung   <-- cai tien 2
        -> giai nen an toan
        -> threat intel (MISP / VirusTotal)
        -> [ML tinh]                                     <-- cai tien 3, tang 1
        -> CAPEv2 sandbox                                <-- cai tien 1
        -> [ML dong] + bo luat                           <-- cai tien 3, tang 2
        -> hop nhat -> ALLOW / WARN / BLOCK

Pipeline khong biet ML co bat hay khong: no chi lam viec voi ``VerdictEngine``.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import shutil
from pathlib import Path
from dataclasses import replace
from typing import Sequence

from amp.archive.detect import inspect_archive
from amp.archive.extract import ExtractStatus, Limits, extract_archive
from amp.archive.quarantine import HeldFile, QuarantineStore, sanitise_filename
from amp.config import Settings
from amp.intel.base import ThreatIntelSource
from amp.models import (
    AnalysisResult,
    ArchiveInfo,
    Decision,
    FileArtifact,
    IntelVerdict,
    SandboxReport,
    ScoreCard,
    Stage,
)
from amp.sandbox.base import Sandbox
from amp.verdict.base import VerdictEngine

logger = logging.getLogger("amp.pipeline")

SEVERITY_ORDER = {
    Decision.ALLOW: 0,
    Decision.WARN: 1,
    Decision.NEED_PASSWORD: 2,
    Decision.ERROR: 3,
    Decision.BLOCK: 4,
}


class AnalysisPipeline:
    def __init__(
        self,
        settings: Settings,
        sandbox: Sandbox,
        engine: VerdictEngine,
        intel_sources: Sequence[ThreatIntelSource] = (),
        quarantine: QuarantineStore | None = None,
    ) -> None:
        self._settings = settings
        self._sandbox = sandbox
        self._engine = engine
        self._intel = tuple(intel_sources)
        self._quarantine = quarantine or QuarantineStore(
            settings.archive.quarantine_dir, settings.archive.session_ttl
        )

    # ------------------------------------------------------------------ public
    @property
    def quarantine(self) -> QuarantineStore:
        return self._quarantine

    @property
    def ml_enabled(self) -> bool:
        return bool(getattr(self._engine, "uses_ml", False))

    def analyse_download(self, content: bytes, filename: str, url: str = "") -> AnalysisResult:
        """Diem vao chinh: phan tich mot file vua duoc tai ve."""
        info = inspect_archive(content)

        if info.is_archive and info.is_encrypted:
            return self._handle_encrypted_archive(content, filename, url, info)

        if info.is_archive:
            return self._analyse_archive_bytes(content, filename, password=None)

        return self._analyse_plain_bytes(content, filename)

    def resume_with_password(
        self, session_id: str, password: str, release: bool = True
    ) -> AnalysisResult:
        """Nguoi dung da nhap mat khau - giai nen roi phan tich tiep.

        ``release=False`` giu lai file goc trong kho cach ly de proxy con co
        cai ma tra ve cho nguoi dung neu ket luan la cho phep tai.
        """
        held = self._quarantine.get(session_id)
        if held is None:
            return AnalysisResult(
                decision=Decision.ERROR,
                summary="Phien da het han hoac khong ton tai. Hay tai lai file.",
                ml_enabled=self.ml_enabled,
            )
        if held.exhausted:
            if release:
                self._quarantine.release(session_id)
            return AnalysisResult(
                decision=Decision.BLOCK,
                summary="Da nhap sai mat khau qua so lan cho phep. File bi chan.",
                session_id=session_id,
                ml_enabled=self.ml_enabled,
            )

        workdir = self._workdir(f"unlock-{session_id}")
        result = self._safe_extract(held.path, workdir, password)
        if result.status is ExtractStatus.WRONG_PASSWORD:
            attempts = self._quarantine.record_attempt(session_id)
            remaining = max(0, held.max_attempts - attempts)
            return AnalysisResult(
                decision=Decision.NEED_PASSWORD,
                summary=f"Mat khau khong dung. Con {remaining} lan thu.",
                session_id=session_id,
                artifact=FileArtifact(
                    path=held.path, filename=held.filename,
                    size=Path(held.path).stat().st_size, sha256="",
                ),
                ml_enabled=self.ml_enabled,
            )
        if not result.ok:
            shutil.rmtree(workdir, ignore_errors=True)
            return self._rejected_archive(
                result.status, result.detail, session_id,
                FileArtifact(path=held.path, filename=held.filename,
                             size=Path(held.path).stat().st_size, sha256=""))

        analysis = self._analyse_artifacts(result.artifacts, password=password)
        if release:
            self._quarantine.release(session_id)
        shutil.rmtree(workdir, ignore_errors=True)
        return AnalysisResult(
            decision=analysis.decision,
            artifact=analysis.artifact,
            scores=analysis.scores,
            deciding_stage=analysis.deciding_stage,
            confidence=analysis.confidence,
            summary=analysis.summary,
            session_id=session_id,
            ml_enabled=self.ml_enabled,
        )

    # --------------------------------------------------------------- archive
    def _handle_encrypted_archive(
        self, content: bytes, filename: str, url: str, info: ArchiveInfo
    ) -> AnalysisResult:
        """Thu cac mat khau pho bien truoc; khong duoc thi moi lam phien nguoi dung."""
        held = self._quarantine.hold(
            content,
            filename=filename,
            url=url,
            archive_type=info.archive_type,
        )
        for candidate in self._settings.archive.default_passwords:
            workdir = self._workdir(f"auto-{held.session_id}")
            attempt = self._safe_extract(held.path, workdir, candidate)
            if attempt.ok:
                analysis = self._analyse_artifacts(attempt.artifacts, password=candidate)
                self._quarantine.release(held.session_id)
                shutil.rmtree(workdir, ignore_errors=True)
                return analysis
            shutil.rmtree(workdir, ignore_errors=True)

        return AnalysisResult(
            decision=Decision.NEED_PASSWORD,
            session_id=held.session_id,
            artifact=FileArtifact(
                path=held.path,
                filename=held.filename,
                size=len(content),
                sha256=hashlib.sha256(content).hexdigest(),
            ),
            summary=(
                f"File nen '{held.filename}' co mat khau nen khong the quet. "
                "Vui long nhap mat khau de he thong giai nen va kiem tra."
            ),
            scores=(
                ScoreCard(
                    stage=Stage.ARCHIVE,
                    probability=0.0,
                    label="encrypted",
                    reasons=(
                        f"Phat hien {info.archive_type} co ma hoa"
                        + (" (ma hoa ca header)." if info.header_encrypted else "."),
                    ),
                ),
            ),
            ml_enabled=self.ml_enabled,
        )

    def _analyse_archive_bytes(
        self, content: bytes, filename: str, password: str | None
    ) -> AnalysisResult:
        token = secrets.token_hex(8)
        staging = self._workdir(f"stage-{token}")
        staging.mkdir(parents=True, exist_ok=True)
        archive_path = staging / sanitise_filename(filename)
        archive_path.write_bytes(content)

        workdir = self._workdir(f"extract-{token}")
        result = self._safe_extract(archive_path, workdir, password)
        try:
            if result.status is ExtractStatus.NEED_PASSWORD:
                return self._handle_encrypted_archive(
                    content, filename, "", inspect_archive(content)
                )
            if not result.ok:
                return self._rejected_archive(
                    result.status, result.detail, None,
                    FileArtifact(path=str(archive_path), filename=filename,
                                 size=len(content),
                                 sha256=hashlib.sha256(content).hexdigest()))
            return self._analyse_artifacts(result.artifacts, password=password)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
            shutil.rmtree(workdir, ignore_errors=True)

    def _rejected_archive(
        self,
        status: ExtractStatus,
        detail: str,
        session_id: str | None,
        artifact: FileArtifact | None = None,
    ) -> AnalysisResult:
        """Tu choi mot file nen.

        ``artifact`` chi de trang canh bao goi dung TEN FILE bi chan. Khong co
        no thi nguoi dung chi thay chu "file", khong biet file nao vua bi chan.
        """
        logger.warning("Tu choi file nen (%s): %s", status.value, detail)
        messages = {
            ExtractStatus.UNSAFE_PATH: "File nen chua duong dan nguy hiem (zip-slip).",
            ExtractStatus.TOO_LARGE: "File nen bung qua lon (nghi ngo decompression bomb).",
            ExtractStatus.TOO_MANY_ENTRIES: "File nen chua qua nhieu muc.",
            ExtractStatus.FAILED: "Khong giai nen duoc file.",
        }
        return AnalysisResult(
            decision=Decision.BLOCK,
            session_id=session_id,
            artifact=artifact,
            summary=messages.get(status, "File nen bi tu choi."),
            deciding_stage=Stage.ARCHIVE,
            confidence=1.0,
            scores=(
                ScoreCard(
                    stage=Stage.ARCHIVE,
                    probability=1.0,
                    label="rejected",
                    reasons=(messages.get(status, "File nen bi tu choi."),),
                ),
            ),
            ml_enabled=self.ml_enabled,
        )

    # ------------------------------------------------------------- artifacts
    def _analyse_plain_bytes(self, content: bytes, filename: str) -> AnalysisResult:
        token = secrets.token_hex(8)
        workdir = self._workdir(f"file-{token}")
        workdir.mkdir(parents=True, exist_ok=True)
        target = workdir / sanitise_filename(filename)
        target.write_bytes(content)
        artifact = FileArtifact(
            path=str(target),
            filename=target.name,
            size=len(content),
            sha256=hashlib.sha256(content).hexdigest(),
        )
        try:
            return self._analyse_artifacts((artifact,), password=None)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    def _analyse_artifacts(
        self, artifacts: Sequence[FileArtifact], password: str | None, depth: int = 1
    ) -> AnalysisResult:
        if not artifacts:
            # Khong lay duoc file nao ra khoi goi nen: co the goi rong that, nhung
            # cung co the la goi hong/dinh dang la ma thu vien cua ta khong doc
            # duoc trong khi may nan nhan van mo duoc. Cac Secure Web Gateway
            # thuong mai xep truong hop nay vao nhom "unscannable" va canh bao
            # chu khong cho qua im lang.
            return AnalysisResult(
                decision=Decision.WARN,
                confidence=0.5,
                summary="Khong doc duoc noi dung ben trong goi nen nen khong the quet.",
                deciding_stage=Stage.ARCHIVE,
                scores=(
                    ScoreCard(
                        stage=Stage.ARCHIVE,
                        probability=0.5,
                        label="unscannable",
                        reasons=(
                            "Goi nen khong cho ra file nao - hoac rong, hoac hong, "
                            "hoac dung dinh dang he thong chua doc duoc.",
                        ),
                    ),
                ),
                ml_enabled=self.ml_enabled,
            )
        results = [
            self._analyse_artifact(artifact, password, depth) for artifact in artifacts
        ]
        return max(results, key=lambda item: (SEVERITY_ORDER[item.decision], item.confidence))

    def _analyse_artifact(
        self, artifact: FileArtifact, password: str | None, depth: int
    ) -> AnalysisResult:
        """Mot file da giai nen ra co the lai la mot goi nen khac.

        Ke tan cong thuong long zip trong zip de lam mu cac he thong chi boc
        mot lop. Ta boc tiep cho den ``AMP_MAX_NESTED_DEPTH`` lop.
        """
        info = inspect_archive(artifact.path)
        if info.is_archive and depth < self._settings.archive.max_nested_depth:
            return self._analyse_nested_archive(artifact, depth)
        if info.is_archive:
            return AnalysisResult(
                decision=Decision.WARN,
                artifact=artifact,
                confidence=0.5,
                summary=(
                    f"Goi nen long nhau qua {self._settings.archive.max_nested_depth} "
                    "lop nen khong quet tiep duoc."
                ),
                deciding_stage=Stage.ARCHIVE,
                scores=(
                    ScoreCard(
                        stage=Stage.ARCHIVE, probability=0.5, label="too_deep",
                        reasons=(
                            f"Dung o lop nen thu {depth} - vuot gioi han "
                            f"{self._settings.archive.max_nested_depth} lop.",
                        ),
                    ),
                ),
                ml_enabled=self.ml_enabled,
            )
        return self._analyse_one(artifact, password)

    def _analyse_nested_archive(
        self, artifact: FileArtifact, depth: int
    ) -> AnalysisResult:
        workdir = self._workdir(f"nested-{depth}-{secrets.token_hex(6)}")
        try:
            result = self._safe_extract(artifact.path, workdir, None)
            if result.status is ExtractStatus.NEED_PASSWORD:
                for candidate in self._settings.archive.default_passwords:
                    attempt = self._safe_extract(artifact.path, workdir, candidate)
                    if attempt.ok:
                        result = attempt
                        break
                else:
                    return AnalysisResult(
                        decision=Decision.WARN,
                        artifact=artifact,
                        confidence=0.5,
                        summary=(
                            f"Ben trong con mot goi nen co mat khau "
                            f"('{artifact.filename}') nen khong quet duoc."
                        ),
                        deciding_stage=Stage.ARCHIVE,
                        scores=(
                            ScoreCard(
                                stage=Stage.ARCHIVE, probability=0.5,
                                label="nested_encrypted",
                                reasons=(
                                    "Goi nen long ben trong co mat khau rieng - "
                                    "he thong khong nhin duoc noi dung.",
                                ),
                            ),
                        ),
                        ml_enabled=self.ml_enabled,
                    )
            if not result.ok:
                return self._rejected_archive(result.status, result.detail, None, artifact)
            inner = tuple(replace(a, depth=depth + 1) for a in result.artifacts)
            return self._analyse_artifacts(inner, password=None, depth=depth + 1)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    def _analyse_one(self, artifact: FileArtifact, password: str | None) -> AnalysisResult:
        intel_verdicts = [source.lookup(artifact.sha256) for source in self._intel]
        cards: list[ScoreCard] = []
        for verdict in intel_verdicts:
            cards.append(
                ScoreCard(
                    stage=Stage.THREAT_INTEL,
                    probability=verdict.score,
                    label="hit" if verdict.hit else "miss",
                    reasons=(f"{verdict.source}: {verdict.detail}",),
                )
            )
        if any(verdict.hit for verdict in intel_verdicts):
            return self._finalise(artifact, intel_verdicts, cards)

        static_card = self._engine.score_static(artifact)
        cards.append(static_card)

        scan_failed = False
        if not self._engine.should_skip_sandbox(static_card):
            try:
                report = self._sandbox.analyze(artifact.path, archive_password=password)
            except Exception as exc:
                cards.append(
                    ScoreCard(
                        stage=Stage.SANDBOX,
                        probability=0.0,
                        label="error",
                        reasons=(f"Sandbox khong tra ve ket qua: {exc}",),
                        enabled=False,
                    )
                )
                report = None
                scan_failed = True
            if report is not None:
                cards.append(
                    ScoreCard(
                        stage=Stage.SANDBOX,
                        probability=0.0,
                        label=report.backend,
                        reasons=(
                            f"{report.backend.upper()} task #{report.task_id}, "
                            f"diem {report.score:.1f}, {len(report.signatures)} canh bao.",
                        ),
                        enabled=False,
                    )
                )
                cards.extend(self._engine.score_report(report))
        else:
            cards.append(
                ScoreCard(
                    stage=Stage.SANDBOX,
                    probability=0.0,
                    label="skipped",
                    reasons=("Bo qua detonate: mo hinh tinh da rat chac chan.",),
                    enabled=False,
                )
            )

        return self._finalise(artifact, intel_verdicts, cards, scan_failed)

    def _finalise(
        self,
        artifact: FileArtifact,
        intel_verdicts: Sequence[IntelVerdict],
        cards: Sequence[ScoreCard],
        scan_failed: bool = False,
    ) -> AnalysisResult:
        verdict = self._engine.decide(intel_verdicts, cards)
        if scan_failed and verdict.decision is Decision.ALLOW:
            # Sandbox chet ma van cho file di qua nghia la ke tan cong chi can
            # lam sandbox ban/chet la bypass ca he thong. Ap dung chinh sach
            # AMP_ON_SCAN_ERROR thay vi mac nhien tin tuong.
            return self._scan_error_result(artifact, cards)
        return AnalysisResult(
            decision=verdict.decision,
            artifact=artifact,
            scores=tuple(cards),
            deciding_stage=verdict.deciding_stage,
            confidence=verdict.confidence,
            summary=verdict.summary,
            ml_enabled=self.ml_enabled,
        )

    def _scan_error_result(
        self, artifact: FileArtifact, cards: Sequence[ScoreCard]
    ) -> AnalysisResult:
        policy = self._settings.on_scan_error
        if policy == "allow":
            decision, summary = Decision.ALLOW, "Khong quet duoc nhung chinh sach cho phep tai."
        elif policy == "block":
            decision, summary = Decision.BLOCK, "Khong quet duoc file nen he thong tu choi tai ve."
        else:
            decision, summary = (
                Decision.WARN,
                "He thong khong quet duoc file nay (sandbox khong phan hoi). "
                "Hay can nhac truoc khi mo.",
            )
        note = ScoreCard(
            stage=Stage.SANDBOX,
            probability=0.5,
            label="scan_failed",
            reasons=(
                f"Khong co ket qua phan tich dong; ap dung chinh sach "
                f"AMP_ON_SCAN_ERROR={policy}.",
            ),
        )
        logger.warning("Khong quet duoc %s - ap dung chinh sach %s", artifact.filename, policy)
        return AnalysisResult(
            decision=decision,
            artifact=artifact,
            scores=tuple(cards) + (note,),
            deciding_stage=Stage.SANDBOX,
            confidence=0.5,
            summary=summary,
            ml_enabled=self.ml_enabled,
        )

    # ----------------------------------------------------------------- helpers
    def _safe_extract(self, source, dest: Path, password: str | None):
        """Goi ``extract_archive`` sao cho khong ngoai le nao thoat ra ngoai.

        ``extract_archive`` da bat rat rong, nhung no goi den ba thu vien ben
        thu ba tren du lieu do nguoi la cung cap; mot ngoai le khong luong
        truoc o day se lam chet nguyen request cua nguoi dung.
        """
        try:
            return extract_archive(source, dest, password=password, limits=self._limits())
        except Exception as exc:  # pragma: no cover - luoi an toan cuoi cung
            logger.exception("Ngoai le khong luong truoc khi giai nen %s", source)
            shutil.rmtree(dest, ignore_errors=True)
            from amp.archive.extract import ExtractResult

            return ExtractResult(ExtractStatus.FAILED, detail=type(exc).__name__)

    def _limits(self) -> Limits:
        archive = self._settings.archive
        return Limits(
            max_entries=archive.max_entries,
            max_total_bytes=archive.max_extracted_mb * 1024 * 1024,
            max_depth=archive.max_nested_depth,
        )

    def _workdir(self, name: str) -> Path:
        return self._settings.archive.extract_dir / name


def build_pipeline(settings: Settings) -> AnalysisPipeline:
    """Dung pipeline day du tu cau hinh (dung o runtime that)."""
    from amp.intel.factory import build_intel_sources
    from amp.sandbox.factory import build_sandbox
    from amp.verdict.factory import build_verdict_engine

    return AnalysisPipeline(
        settings=settings,
        sandbox=build_sandbox(settings.sandbox),
        engine=build_verdict_engine(settings),
        intel_sources=build_intel_sources(settings.intel),
    )
