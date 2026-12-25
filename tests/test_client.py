"""The client driver against the fixture server (RFC 8907 sec. 4.4, 5.4.2.1, 5.4.3).

Provenance: both ends are this package, over real loopback TCP, so these tests pin the driver's
decisions (what it sends, when it falls back, when it gives up) and not interoperability. The
server's behaviour is itself pinned field by field in ``test_server.py``. No vendor capture;
ROADMAP.md keeps ``interop.vendor-capture`` open.
"""

from __future__ import annotations

import asyncio

import pytest

from tacacs import header as hdr
from tacacs.body import AuthenStatus
from tacacs.client import AuthResult, NoServerAnswered, login
from tacacs.server import SecretStore, StaticPolicy, start_server

SECRET = b"a-secret-of-at-least-32-characters!!"
OTHER = b"another-secret-entirely-xxxxxxxx"


def policy(secret=SECRET):
    return StaticPolicy(
        SecretStore({"127.0.0.1": secret}),
        users={b"alice": b"wonderland"},
        allowed=frozenset({b"show"}),
    )


async def listen(pol):
    server = await start_server("127.0.0.1", 0, pol)
    return server, ("127.0.0.1", server.sockets[0].getsockname()[1])


async def test_login_against_the_fixture_server():
    server, address = await listen(policy())
    async with server:
        passed = await login(address, SECRET, "alice", "wonderland")
        assert isinstance(passed, AuthResult)
        assert passed.passed
        assert passed.status == AuthenStatus.PASS
        assert passed.server == f"127.0.0.1:{address[1]}"
        failed = await login(address, SECRET, "alice", "not-the-password")
        assert not failed.passed
        assert failed.status == AuthenStatus.FAIL
        # an unknown user is a FAIL from the server, not an error of the client
        assert not (await login(address, SECRET, "mallory", "x")).passed


async def test_login_answers_getuser_when_the_start_carries_no_user():
    pol = policy()
    server, address = await listen(pol)
    async with server:
        # the fixture asks GETUSER for an empty user name; the driver answers with the name
        result = await login(address, SECRET, "alice", "wonderland", send_user_in_start=False)
        assert result.passed


async def test_a_server_error_falls_back_to_the_backup_server():
    primary, first = await listen(policy(OTHER))  # a wrong secret is answered ERROR (sec. 4.5)
    backup, second = await listen(policy())
    async with primary, backup:
        result = await login([first, second], SECRET, "alice", "wonderland")
        assert result.passed
        assert result.server.endswith(f":{second[1]}")
        # a FAIL is an answer, not an error: it does not go on to the backup
        denied = await login([first, second], SECRET, "alice", "wrong")
        assert not denied.passed
        assert denied.server.endswith(f":{second[1]}")


async def test_a_dead_or_silent_server_is_skipped_and_all_failing_is_an_error():
    async def silent(reader, writer):
        # connects, never answers (sec. 4.4 para 8), ends when the client leaves
        await reader.read()
        writer.close()  # on 3.12 the server's wait_closed() waits for every open connection

    quiet = await asyncio.start_server(silent, "127.0.0.1", 0)
    quiet_address = ("127.0.0.1", quiet.sockets[0].getsockname()[1])
    probe = await asyncio.start_server(silent, "127.0.0.1", 0)
    closed_address = ("127.0.0.1", probe.sockets[0].getsockname()[1])
    probe.close()
    await probe.wait_closed()  # nothing listens here now: connection refused
    good, good_address = await listen(policy())
    async with quiet, good:
        result = await login(
            [closed_address, quiet_address, good_address],
            SECRET,
            "alice",
            "wonderland",
            timeout=0.3,
        )
        assert result.passed
        assert result.server.endswith(f":{good_address[1]}")
        with pytest.raises(NoServerAnswered) as gave_up:
            await login([closed_address, quiet_address], SECRET, "alice", "wonderland", timeout=0.3)
        assert len(gave_up.value.errors) == 2  # one reason per server tried
        assert SECRET.decode() not in str(gave_up.value)
    with pytest.raises(ValueError, match="at least one server"):
        await login([], SECRET, "alice", "wonderland")


async def test_the_driver_sends_an_obfuscated_ascii_login_start():
    seen = []

    async def capture(reader, writer):
        raw = await reader.readexactly(hdr.HEADER_LENGTH)
        seen.append(hdr.decode_header(raw))
        writer.close()

    server = await asyncio.start_server(capture, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        with pytest.raises(NoServerAnswered):
            await login(("127.0.0.1", port), SECRET, "alice", "wonderland", timeout=1)
    (first,) = seen
    assert (first.major, first.minor, first.type, first.seq_no) == (0xC, 0, 1, 1)
    assert not first.unencrypted  # obfuscated
    assert not first.single_connect  # one session per connection


async def test_login_over_tls_sets_the_unencrypted_flag_and_needs_no_secret():
    from tacacs.tls import PSK_SUPPORTED, psk_client_context, psk_server_context

    if not PSK_SUPPORTED:
        pytest.skip("the PSK handshake used here needs Python 3.13 (ssl PSK callbacks)")
    key = bytes(range(32))
    identity = "tacacs-client-0001-identity"
    pol = StaticPolicy(SecretStore(), users={b"alice": b"wonderland"})
    server = await start_server(
        "127.0.0.1", 0, pol, ssl_context=psk_server_context({identity: key})
    )
    address = ("127.0.0.1", server.sockets[0].getsockname()[1])
    async with server:
        result = await login(
            address, None, "alice", "wonderland", ssl_context=psk_client_context(identity, key)
        )
        assert result.passed
        # a plain TCP client cannot use a TLS server: the secret is no substitute
        with pytest.raises(NoServerAnswered):
            await login(address, SECRET, "alice", "wonderland", timeout=1)
    with pytest.raises(ValueError, match="secret"):
        await login(address, None, "alice", "wonderland")  # TCP with no secret is refused


async def test_the_driver_aborts_a_conversation_that_never_ends():
    from tacacs.body import AuthenContinue, AuthenReply
    from tacacs.header import Header, PacketType
    from tacacs.obfuscation import deobfuscate, obfuscate

    aborted = []

    async def stubborn(reader, writer):
        # always asks for a user name again: the driver must give up instead of answering forever
        seq = 1
        try:
            while True:
                header = hdr.decode_header(await reader.readexactly(hdr.HEADER_LENGTH))
                body = deobfuscate(await reader.readexactly(header.length), header, SECRET)
                if seq > 1:
                    cont = AuthenContinue.decode(body)
                    if cont.abort:
                        aborted.append(True)
                        break
                seq = header.seq_no + 1
                reply = AuthenReply(AuthenStatus.GETUSER, server_msg=b"again").encode()
                out = Header(0xC, 0, PacketType.AUTHEN, seq, 0, header.session_id, len(reply))
                writer.write(hdr.encode_header(out) + obfuscate(reply, out, SECRET))
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        writer.close()

    server = await asyncio.start_server(stubborn, "127.0.0.1", 0)
    address = ("127.0.0.1", server.sockets[0].getsockname()[1])
    async with server:
        result = await login(address, SECRET, "alice", "wonderland", timeout=2)
    assert not result.passed  # the driver aborted (sec. 5.4.3) and reports a FAIL
    assert aborted == [True]
