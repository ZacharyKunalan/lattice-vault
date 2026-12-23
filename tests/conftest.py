from pathlib import Path

import pytest

from latticevault.crypto import KdfParams
from latticevault.vault import Vault

PASSWORD = "correct horse battery staple"
# Real settings are slow on purpose. Weak ones keep the tests quick.
FAST = KdfParams(time_cost=1, memory_kib=64, parallelism=1)

GITHUB = {
    "site": "GitHub",
    "username": "demo@example.com",
    "password": "s3cret-Pässword",
    "url": "https://github.com",
    "notes": "line one\nline two",
}


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "test.lvault"


@pytest.fixture
def vault(path: Path) -> Vault:
    return Vault.create(path, PASSWORD, FAST)
