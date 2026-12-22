"""Settings for every test here."""

import os
import shutil

import pytest


def pytest_configure():
    # The tests that check archives with unrar skip without it.
    if "RARS_REQUIRE_EXTERNAL_DECODERS" in os.environ and not shutil.which("unrar"):
        pytest.exit("RARS_REQUIRE_EXTERNAL_DECODERS is set, but unrar is not installed", 1)
