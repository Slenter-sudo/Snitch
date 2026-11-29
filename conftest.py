# Having this file in the project root makes pytest add the root folder to the import
# path, so tests can do "from target_app.main import app".
#
# Tests never call a real LLM: they ignore the API key in .env (so running the tests does
# not spend your quota or send code to the LLM provider) and clear the key variables.
# Tests that check the LLM path pass a fake client themselves.

import pytest

LLM_KEY_VARS = (
    "OPENAI_API_KEY",
    "SNITCH_LLM_API_KEY",
    "SNITCH_FIX_API_KEY",
)


@pytest.fixture(autouse=True)
def no_real_llm(monkeypatch):
    monkeypatch.setenv("SNITCH_IGNORE_DOTENV", "1")  # also reaches `cli.py` started by tests
    for name in LLM_KEY_VARS:
        monkeypatch.delenv(name, raising=False)
