"""Windows agent tests. They run on Windows only (CI's windows-latest, or a developer's machine):

    cd agent
    python -m pytest tests_windows

Tests that change accounts (on a throwaway account) need an administrator shell and are skipped otherwise.
"""

import os
import sys

import pytest

AGENT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, AGENT)
sys.path.insert(0, os.path.join(AGENT, "tests"))

if sys.platform != "win32":  # pragma: no cover
    collect_ignore_glob = ["test_*.py"]
else:
    from fake_server import FakeServer, serving, sign  # noqa: E402, F401

    @pytest.fixture
    def server():
        with serving(FakeServer()) as fake:
            yield fake


@pytest.fixture
def insecure_config(tmp_path):
    path = tmp_path / "agent.conf"
    path.write_text("[agent]\nallow_insecure_http = true\n")
    return str(path)
