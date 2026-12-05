import os
from types import SimpleNamespace

import pytest
from dotenv import dotenv_values
from fastapi.testclient import TestClient
from pydantic import ValidationError

from osprey.api.v1.endpoints import config as endpoint
from osprey.core import config
from osprey.main import app
from osprey.services import llm_service


def test_dotenv_round_trip_and_duplicate_definitions(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("# preserved\nexport LLM_API_KEY=old\nLLM_API_KEY=duplicate\nUNRELATED=yes\n")
    monkeypatch.setenv("OSPREY_ENV_FILE", str(env))
    monkeypatch.setenv("LLM_API_KEY", "old")
    monkeypatch.setenv("LLM_API_BASE", "")
    value = "a # b'c\\d"
    config.set_dotenv_values({"LLM_API_KEY": value, "LLM_API_BASE": ""})
    assert dotenv_values(env)["LLM_API_KEY"] == value
    assert dotenv_values(env)["UNRELATED"] == "yes"
    assert dotenv_values(env)["LLM_API_BASE"] == ""
    assert "LLM_API_KEY=old" not in env.read_text(encoding="utf-8")


@pytest.mark.parametrize("field", ["model", "api_key", "api_base"])
def test_settings_reject_multiline_values(field):
    with pytest.raises(ValidationError):
        endpoint.LLMConfigUpdate(**{field: "value\nANOTHER_SETTING=bad"})


@pytest.mark.parametrize("api_key", ["synthetic-secret\n", {"nested": "synthetic-secret"}])
def test_settings_validation_never_echoes_submitted_key(api_key):
    with TestClient(app) as client:
        response = client.post("/api/v1/config/llm", json={"api_key": api_key})
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "api_key"]
    assert "synthetic-secret" not in response.text


def test_provider_switch_clears_stale_credentials_but_same_provider_keeps(monkeypatch):
    settings = SimpleNamespace(model="openai/old", api_key="old", api_base="https://old.test")
    writes = []
    monkeypatch.setattr(config, "get_settings", lambda: SimpleNamespace(llm=settings))
    monkeypatch.setattr(config, "set_dotenv_values", lambda values: writes.append(values))
    monkeypatch.setattr(endpoint, "reload_settings", lambda: None)
    monkeypatch.setattr(endpoint, "reload_llm_service", lambda: SimpleNamespace(settings=settings))
    monkeypatch.setattr(endpoint, "llm_configured", lambda: True)
    monkeypatch.setattr(endpoint, "llm_configured_reason", lambda: "")
    endpoint.set_llm_config(endpoint.LLMConfigUpdate(model="openai/new"))
    assert writes[-1] == {"LLM_MODEL": "openai/new"}
    endpoint.set_llm_config(endpoint.LLMConfigUpdate(model="ollama/local"))
    assert writes[-1] == {"LLM_MODEL": "ollama/local", "LLM_API_KEY": "", "LLM_API_BASE": ""}
    endpoint.set_llm_config(endpoint.LLMConfigUpdate(model="anthropic/model", api_key="new"))
    assert writes[-1]["LLM_API_KEY"] == "new"


@pytest.mark.parametrize(
    ("base", "key", "updates"),
    [
        ("https://old.test/", None, {"LLM_API_BASE": "https://old.test/"}),
        ("https://other.test", None, {"LLM_API_BASE": "https://other.test", "LLM_API_KEY": ""}),
        ("", None, {"LLM_API_BASE": "", "LLM_API_KEY": ""}),
        ("https://old.test/v2", "\ufeffreplacement", {"LLM_API_BASE": "https://old.test/v2", "LLM_API_KEY": "replacement"}),
    ],
)
def test_endpoint_scopes_saved_key_to_api_base(monkeypatch, base, key, updates):
    settings = SimpleNamespace(model="openai/model", api_key="original", api_base="https://old.test")
    writes = []
    monkeypatch.setattr(config, "get_settings", lambda: SimpleNamespace(llm=settings))
    monkeypatch.setattr(config, "set_dotenv_values", writes.append)
    monkeypatch.setattr(endpoint, "reload_llm_service", lambda: SimpleNamespace(settings=settings))
    monkeypatch.setattr(endpoint, "llm_configured", lambda: True)
    monkeypatch.setattr(endpoint, "llm_configured_reason", lambda: "")

    endpoint.set_llm_config(endpoint.LLMConfigUpdate(api_base=base, api_key=key))

    assert writes == [updates]


def test_creating_model_service_leaves_ambient_credentials_untouched(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "ambient-key")
    monkeypatch.setenv("OPENAI_API_BASE", "https://ambient.test/v1")
    monkeypatch.setattr(llm_service.litellm, "api_key", None)
    monkeypatch.setattr(llm_service.litellm, "api_base", None)

    service = llm_service.LLMService(config.LLMSettings(
        model="openai/fixture", api_key="operator-key", api_base="https://operator.test/v1",
    ))

    assert service.settings.api_key == "operator-key"
    assert os.environ["OPENAI_API_KEY"] == "ambient-key"
    assert os.environ["OPENAI_API_BASE"] == "https://ambient.test/v1"
    assert llm_service.litellm.api_key is None
    assert llm_service.litellm.api_base is None
