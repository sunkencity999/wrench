"""Suite-wide guards."""

import pytest


@pytest.fixture(autouse=True)
def _no_update_check_over_the_network(monkeypatch):
    """The heartbeat looks for a newer wrench once a day. No test may reach
    GitHub for it; the update tests replace this seam with their own."""
    from wrench import update

    def refuse(url):
        raise OSError("network disabled in tests")
    monkeypatch.setattr(update, "_get", refuse)
