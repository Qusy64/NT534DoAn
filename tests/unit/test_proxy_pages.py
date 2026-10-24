"""Kiem thu cac trang HTML - trong tam la chong XSS tu ten file."""

from __future__ import annotations

from amp.models import AnalysisResult, Decision, FileArtifact, ScoreCard, Stage
from amp.proxy.pages import blocked_page, page_for, password_prompt_page

ARTIFACT = FileArtifact(path="/tmp/x", filename="hoa-don.zip", size=1, sha256="a" * 64)


def test_password_page_shows_filename_and_session() -> None:
    html = password_prompt_page("hoa-don.zip", "SESSION123", "http://amp.local/amp/unlock").decode()
    assert "hoa-don.zip" in html
    assert 'value="SESSION123"' in html
    assert 'action="http://amp.local/amp/unlock"' in html
    assert 'type="password"' in html


def test_filename_is_html_escaped() -> None:
    evil = '<script>alert("xss")</script>.zip'
    html = password_prompt_page(evil, "s", "/u").decode()
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_session_id_is_escaped_in_hidden_field() -> None:
    html = password_prompt_page("a.zip", '"><script>x</script>', "/u").decode()
    assert "<script>" not in html


def test_error_message_is_shown_when_password_wrong() -> None:
    html = password_prompt_page("a.zip", "s", "/u", error="Mat khau khong dung. Con 3 lan thu.").decode()
    assert "Con 3 lan thu" in html


def test_blocked_page_lists_reasons() -> None:
    result = AnalysisResult(
        decision=Decision.BLOCK, artifact=ARTIFACT, summary="Bi chan",
        scores=(ScoreCard(stage=Stage.RULES, probability=1.0, label="malicious",
                          reasons=("Nhan dien ho ma doc: RedLine.",)),),
    )
    html = blocked_page(result).decode()
    assert "RedLine" in html
    assert "hoa-don.zip" in html


def test_reasons_from_disabled_cards_are_hidden() -> None:
    result = AnalysisResult(
        decision=Decision.BLOCK, artifact=ARTIFACT, summary="x",
        scores=(ScoreCard(stage=Stage.ML_STATIC, probability=0.0, label="disabled",
                          reasons=("khong duoc hien thi",), enabled=False),),
    )
    assert "khong duoc hien thi" not in blocked_page(result).decode()


def test_page_for_maps_decisions_to_status_codes() -> None:
    def result(decision: Decision) -> AnalysisResult:
        return AnalysisResult(decision=decision, artifact=ARTIFACT, summary="s", session_id="sid")

    assert page_for(result(Decision.BLOCK), action_url="/u", continue_url="/c")[0] == 403
    assert page_for(result(Decision.WARN), action_url="/u", continue_url="/c")[0] == 200
    assert page_for(result(Decision.ALLOW), action_url="/u", continue_url="/c")[0] == 200
    assert page_for(result(Decision.ERROR), action_url="/u", continue_url="/c")[0] == 400
    assert page_for(result(Decision.NEED_PASSWORD), action_url="/u", continue_url="/c")[0] == 200


def test_page_for_need_password_renders_the_form() -> None:
    result = AnalysisResult(
        decision=Decision.NEED_PASSWORD, artifact=ARTIFACT,
        summary="Mat khau khong dung. Con 2 lan thu.", session_id="sid",
    )
    status, body = page_for(result, action_url="/amp/unlock", continue_url="/c")
    assert status == 200
    assert "Con 2 lan thu" in body.decode()
