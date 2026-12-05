"""Obligation rows whose evidence is one small test (see ROADMAP.md)."""

from __future__ import annotations

import pytest

from tacacs.client import login
from tacacs.server import SecretStore, StaticPolicy, start_server

SECRET = b"a-secret-of-at-least-32-characters!!"


async def test_login():
    """``client.login()``: PASS for the right password, FAIL for the wrong one, a refused empty input."""
    policy = StaticPolicy(SecretStore({"127.0.0.1": SECRET}), users={b"alice": b"wonderland"})
    server = await start_server("127.0.0.1", 0, policy)
    address = ("127.0.0.1", server.sockets[0].getsockname()[1])
    async with server:
        assert (await login(address, SECRET, "alice", "wonderland")).passed
        assert not (await login(address, SECRET, "alice", "nope")).passed
    with pytest.raises(ValueError, match="at least one server"):
        await login([], SECRET, "alice", "wonderland")
