"""Isolate application settings before backend or CLI tests import the app."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory

_test_settings = TemporaryDirectory(prefix="osprey-test-settings-")
_test_env = Path(_test_settings.name) / ".env"
_test_env.touch()
os.environ["OSPREY_ENV_FILE"] = str(_test_env)

# LiteLLM loads .env on import in development mode. Use its bundled model
# metadata so test collection also works without its remote catalog.
os.environ["LITELLM_MODE"] = "PRODUCTION"
os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"
os.environ.pop("OSPREY_MCP_HTTP", None)
