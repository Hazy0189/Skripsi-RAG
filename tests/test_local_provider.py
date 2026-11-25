"""Offline provider-selection contract. No model is downloaded or invoked here."""
from unittest.mock import Mock

import pytest

from skripsi_rag.llm_assessment import LlmAssessmentError, analyze_with_llm
from skripsi_rag.pipeline import run_assessment
from skripsi_rag.va_batch import run_va_batch
from skripsi_rag.va_import import parse_acunetix_csv
from test_va_import import csv_bytes, finding
from test_pipeline_runner import ASSET, NVD, prediction


def test_unsupported_provider_is_rejected_before_any_model_call():
    with pytest.raises(LlmAssessmentError):
        analyze_with_llm(api_key="", cve_desc="d", original_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                         asset_context={}, provider="kubernetes")


def test_local_ollama_assessment_requires_neither_consent_nor_api_key():
    analyzer = Mock(return_value=prediction(no_context=True))
    result = run_assessment(NVD, ASSET, experiment_id="E1", provider="ollama",
                            cloud_consent=False, analyzer=analyzer)
    assert result["status"] == "complete"
    assert result["llm_provider"] == "ollama"
    assert analyzer.call_args.kwargs["provider"] == "ollama"


def test_gemini_assessment_still_blocks_without_consent():
    analyzer = Mock()
    result = run_assessment(NVD, ASSET, experiment_id="E1", provider="gemini",
                            cloud_consent=False, analyzer=analyzer)
    assert result["status"] == "blocked"
    assert result["failures"][0]["error_type"] == "cloud_consent_required"
    analyzer.assert_not_called()


def test_ollama_batch_runs_without_cloud_consent():
    report = parse_acunetix_csv(csv_bytes([finding()]))
    assessor = Mock(return_value={"status": "complete", "applicability": None})
    batch = run_va_batch(report, {finding()["Target"]: "A"}, {"A": {"asset_id": "A"}},
                         provider="ollama", cloud_consent=False,
                         fetcher=Mock(return_value=(NVD, "ok")), assessor=assessor)
    assert batch["cases"][0]["status"] == "complete"
    assert assessor.call_args.kwargs["provider"] == "ollama"


def test_experiment_config_validates_provider():
    from evaluation.config import ExperimentConfig
    assert ExperimentConfig(provider="ollama").provider == "ollama"
    with pytest.raises(ValueError, match="provider"):
        ExperimentConfig(provider="kubernetes")
