"""The fixture server: one secret per client, sessions, Single Connection Mode, wrong secrets.

Provenance: the client side is hand-driven in this file with the package's own header, body and
obfuscation codecs (all pinned by their own tests), over a real loopback TCP connection to the
server. The replies are checked field by field against RFC 8907 sec. 5.2, 6.2 and 7.2. No vendor
capture; ROADMAP.md keeps ``interop.vendor-capture`` open.
"""

from __future__ import annotations

import asyncio
import logging

import pytest

from tacacs import header as hdr
from tacacs.body import (
    AcctFlag,
    AcctReply,
    AcctStatus,
    AuthenContinue,
    AuthenReply,
    AuthenStatus,
    AuthorReply,
    AuthorStatus,
    account_command,
    authenticate_start,
    authorize_command,
)
from tacacs.header import FLAG_SINGLE_CONNECT, Header, PacketType
from tacacs.obfuscation import deobfuscate, obfuscate
from tacacs.server import SecretStore, StaticPolicy, start_server

SECRET = b"a-secret-of-at-least-32-characters!!"
OTHER = b"another-secret-entirely-xxxxxxxx"


class Client:
    def __init__(self, reader, writer, secret=SECRET):
        self.reader, self.writer, self.secret = reader, writer, secret

    async def send(self, kind, session, seq, body, *, flags=0, secret=None):
        header = Header(0xC, 0, kind, seq, flags, session, len(body))
        wire = obfuscate(body, header, secret or self.secret)
        self.writer.write(hdr.encode_header(header) + wire)
        await self.writer.drain()

    async def receive(self):
        raw = await asyncio.wait_for(self.reader.readexactly(hdr.HEADER_LENGTH), 5)
        header = hdr.decode_header(raw)
        body = await self.reader.readexactly(header.length)
        return header, deobfuscate(body, header, self.secret)

    async def closed(self):
        try:
            return await asyncio.wait_for(self.reader.read(1), 5) == b""
        except ConnectionResetError:  # Windows reports an unread-data close as a reset
            return True


async def running(policy):
    server = await start_server("127.0.0.1", 0, policy)
    return server, server.sockets[0].getsockname()[1]


async def connect(port, secret=SECRET):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    return Client(reader, writer, secret)


def policy():
    return StaticPolicy(
        SecretStore({"127.0.0.1": SECRET}),
        users={b"alice": b"wonderland"},
        allowed=frozenset({b"show"}),
    )


async def test_serve():
    server, port = await running(policy())
    async with server:
        c = await connect(port)
        # an ASCII login with a username in the START: GETPASS (noecho), then PASS (sec. 5)
        start = authenticate_start("alice", "tty1", "127.0.0.1")
        await c.send(PacketType.AUTHEN, 0xAAAA0001, 1, start.encode())
        header, body = await c.receive()
        reply = AuthenReply.decode(body)
        assert (header.seq_no, header.session_id) == (2, 0xAAAA0001)
        assert reply.status == AuthenStatus.GETPASS
        assert reply.noecho
        await c.send(PacketType.AUTHEN, 0xAAAA0001, 3, AuthenContinue(b"wonderland").encode())
        header, body = await c.receive()
        assert header.seq_no == 4
        assert AuthenReply.decode(body).status == AuthenStatus.PASS
        # not negotiated: the connection closes after the first session (sec. 4.3 para 6)
        assert await c.closed()
        c.writer.close()


async def test_wrong_password_authorization_and_accounting():
    p = policy()
    server, port = await running(p)
    async with server:
        c = await connect(port)
        await c.send(PacketType.AUTHEN, 1, 1, authenticate_start("", "tty1").encode())
        assert AuthenReply.decode((await c.receive())[1]).status == AuthenStatus.GETUSER
        await c.send(PacketType.AUTHEN, 1, 3, AuthenContinue(b"alice").encode())
        assert AuthenReply.decode((await c.receive())[1]).status == AuthenStatus.GETPASS
        await c.send(PacketType.AUTHEN, 1, 5, AuthenContinue(b"wrong").encode())
        assert AuthenReply.decode((await c.receive())[1]).status == AuthenStatus.FAIL
        c.writer.close()
        c = await connect(port)
        await c.send(PacketType.AUTHOR, 2, 1, authorize_command("alice", "show", ["ip"]).encode())
        assert AuthorReply.decode((await c.receive())[1]).status == AuthorStatus.PASS_ADD
        c.writer.close()
        c = await connect(port)
        await c.send(PacketType.AUTHOR, 3, 1, authorize_command("alice", "reload").encode())
        assert AuthorReply.decode((await c.receive())[1]).status == AuthorStatus.FAIL
        c.writer.close()
        c = await connect(port)
        request = account_command("alice", "show", 7, flags=AcctFlag.START | AcctFlag.STOP)
        await c.send(PacketType.ACCT, 4, 1, request.encode())
        # START together with STOP is INVALID in Table 2 and the server MUST answer ERROR
        assert AcctReply.decode((await c.receive())[1]).status == AcctStatus.ERROR
        c.writer.close()
        c = await connect(port)
        good = account_command("alice", "show", 8, flags=AcctFlag.STOP)
        await c.send(PacketType.ACCT, 5, 1, good.encode())
        assert AcctReply.decode((await c.receive())[1]).status == AcctStatus.SUCCESS
        assert p.accounted[-1].flags == AcctFlag.STOP
        c.writer.close()


async def test_single_connection_multiplexes_sessions():
    server, port = await running(policy())
    async with server:
        c = await connect(port)
        request = authorize_command("alice", "show").encode()
        await c.send(PacketType.AUTHOR, 11, 1, request, flags=FLAG_SINGLE_CONNECT)
        header, _ = await c.receive()
        assert header.single_connect  # the server grants it in its first reply (sec. 4.3 para 4)
        # the connection stays open and carries a second session; the flag is ignored now
        await c.send(PacketType.AUTHOR, 12, 1, request)
        header, body = await c.receive()
        assert header.session_id == 12
        assert not header.single_connect
        assert AuthorReply.decode(body).status == AuthorStatus.PASS_ADD
        # a repeated session id on the connection ends it
        await c.send(PacketType.AUTHOR, 11, 1, request)
        assert await c.closed()
        c.writer.close()


async def test_server_does_not_grant_single_connect_when_disabled():
    p = policy()
    p.allow_single_connect = False
    server, port = await running(p)
    async with server:
        c = await connect(port)
        request = authorize_command("alice", "show").encode()
        await c.send(PacketType.AUTHOR, 1, 1, request, flags=FLAG_SINGLE_CONNECT)
        header, _ = await c.receive()
        assert not header.single_connect
        assert await c.closed()
        c.writer.close()


async def test_wrong_secret_gets_error_and_ends_the_connection():
    server, port = await running(policy())
    async with server:
        c = await connect(port)
        body = authorize_command("alice", "show").encode()
        # obfuscated with another secret the lengths no longer add up (sec. 4.5): the answer is ERROR
        await c.send(PacketType.AUTHOR, 21, 1, body, flags=FLAG_SINGLE_CONNECT, secret=OTHER)
        header, reply = await c.receive()
        assert AuthorReply.decode(reply).status == AuthorStatus.ERROR
        assert not header.single_connect
        assert await c.closed()
        c.writer.close()


async def test_secret_per_client():
    # the client address 127.0.0.1 has no secret here: the server answers nothing and closes
    other = StaticPolicy(SecretStore({"192.0.2.0/24": SECRET}))
    server, port = await running(other)
    async with server:
        c = await connect(port)
        await c.send(PacketType.AUTHOR, 1, 1, authorize_command("alice", "show").encode())
        assert await c.closed()
        c.writer.close()


async def test_an_idle_connection_is_closed_after_the_idle_timeout():
    """RFC 8907 sec. 4.3: "a server MUST be configured to time out a Single Connection Mode TCP connection
    after a specific period of inactivity". D1 finding 8: `handle_connection` had no read timeout at all."""
    server = await start_server("127.0.0.1", 0, policy(), idle_timeout=0.3)
    port = server.sockets[0].getsockname()[1]
    async with server:
        silent = await connect(port)  # sends nothing
        slow = await connect(port)
        slow.writer.write(b"\xc0\x01\x01\x00")  # four bytes of a twelve byte header, then nothing
        await slow.writer.drain()
        assert await silent.closed()
        assert await slow.closed()
        silent.writer.close()
        slow.writer.close()


def test_the_default_idle_timeout_and_connection_cap_are_finite():
    import inspect

    from tacacs.server import handle_connection, serve

    for function in (start_server, serve):
        parameters = inspect.signature(function).parameters
        assert parameters["idle_timeout"].default == 300.0
        assert parameters["max_connections"].default == 1024
        assert parameters["max_active_sessions"].default == 64
    assert inspect.signature(handle_connection).parameters["idle_timeout"].default == 300.0


async def test_connections_over_the_cap_are_closed_unanswered_and_a_slot_frees_when_one_ends():
    server = await start_server("127.0.0.1", 0, policy(), max_connections=2)
    port = server.sockets[0].getsockname()[1]
    async with server:
        first, second = await connect(port), await connect(port)
        request = authorize_command("alice", "show").encode()
        await first.send(PacketType.AUTHOR, 1, 1, request, flags=FLAG_SINGLE_CONNECT)
        await first.receive()  # the first two are being served
        await second.send(PacketType.AUTHOR, 2, 1, request, flags=FLAG_SINGLE_CONNECT)
        await second.receive()
        third = await connect(port)
        assert await third.closed()  # no answer, no state: closed at once
        third.writer.close()
        first.writer.close()
        for _ in range(50):  # the server notices the close and frees the slot
            fourth = await connect(port)
            await fourth.send(PacketType.AUTHOR, 4, 1, request)
            try:
                header, _ = await asyncio.wait_for(fourth.receive(), 1)
            except (asyncio.IncompleteReadError, ConnectionError, TimeoutError):
                fourth.writer.close()
                await asyncio.sleep(0.05)
                continue
            assert header.session_id == 4
            fourth.writer.close()
            break
        else:
            pytest.fail("a slot never freed after a connection closed")
        second.writer.close()


async def test_a_peer_that_never_completes_sessions_is_cut_off_at_the_session_cap():
    server = await start_server("127.0.0.1", 0, policy(), max_active_sessions=2)
    port = server.sockets[0].getsockname()[1]
    async with server:
        c = await connect(port)
        start = authenticate_start("", "tty1").encode()
        await c.send(PacketType.AUTHEN, 1, 1, start, flags=FLAG_SINGLE_CONNECT)
        assert AuthenReply.decode((await c.receive())[1]).status == AuthenStatus.GETUSER
        await c.send(PacketType.AUTHEN, 2, 1, start)  # GETUSER keeps both sessions open
        assert AuthenReply.decode((await c.receive())[1]).status == AuthenStatus.GETUSER
        await c.send(PacketType.AUTHEN, 3, 1, start)
        assert await c.closed()
        c.writer.close()


def test_the_fixture_password_check_is_constant_time():
    """A fixture, but a copy-paste target: the comparison must not be `==` on the secret."""
    import tacacs.server as module

    source = __import__("inspect").getsource(module.StaticPolicy.authen_continue)
    assert "compare_digest" in source
    assert "known == " not in source


def test_secret_store_lookup_and_warnings(caplog):
    store = SecretStore(
        {
            "10.0.0.0/8": b"x" * 32,
            "10.1.0.0/16": b"y" * 32,
            "10.2.3.4": b"short",
            "2001:db8::/32": b"x" * 32,
        }
    )
    assert store.lookup("10.9.9.9") == b"x" * 32
    assert store.lookup("10.1.2.3") == b"y" * 32  # the most specific network wins
    assert store.lookup("10.2.3.4") == b"short"
    assert store.lookup("2001:db8::1") == b"x" * 32
    assert store.lookup("192.0.2.1") is None
    assert store.lookup("::1") is None
    text = " ".join(store.warnings())
    assert "shorter than 16" in text
    assert "10.2.3.4" in text
    assert "share one secret" in text
    assert "x" * 32 not in text
    assert "x" * 32 not in repr(store)
    assert "yyyy" not in repr(store)
    assert SecretStore({"10.0.0.1": b"s" * 64}).lookup("10.0.0.1") == b"s" * 64  # 32+ accepted
    with pytest.raises(ValueError, match="non-empty"):
        store.add("10.0.0.9", b"")

    async def start():
        with caplog.at_level(logging.WARNING, logger="tacacs.server"):
            server = await start_server("127.0.0.1", 0, StaticPolicy(store))
            server.close()
            await server.wait_closed()

    asyncio.run(start())
    assert any("share one secret" in r.getMessage() for r in caplog.records)


async def test_unencrypted_flag_is_refused_unless_allowed():
    # sec. 4.1: the unencrypted flag MUST NOT be used in production, so the server closes on it
    server, port = await running(policy())
    async with server:
        c = await connect(port)
        body = authorize_command("alice", "show").encode()
        header = Header(0xC, 0, PacketType.AUTHOR, 1, 0x01, 31, len(body))
        c.writer.write(hdr.encode_header(header) + body)
        assert await c.closed()
        c.writer.close()
    lax = policy()
    lax.allow_unencrypted = True
    server, port = await running(lax)
    async with server:
        c = await connect(port)
        c.writer.write(hdr.encode_header(header) + body)
        answer = hdr.decode_header(await c.reader.readexactly(12))
        assert answer.unencrypted
        assert (
            AuthorReply.decode(await c.reader.readexactly(answer.length)).status
            == AuthorStatus.PASS_ADD
        )
        c.writer.close()


# --- TACACS+ over TLS 1.3 (RFC 9887) ----------------------------------------------------------

TLS_IDENTITY = "tacacs-client-0001-identity"
TLS_KEY = bytes(range(32))


async def tls_connect(port, key=TLS_KEY):
    from tacacs.tls import psk_client_context

    context = psk_client_context(TLS_IDENTITY, key)
    reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=context)
    return reader, writer


async def tls_send(writer, kind, session, seq, body, *, flags=hdr.FLAG_UNENCRYPTED):
    header = Header(0xC, 0, kind, seq, flags, session, len(body))
    writer.write(hdr.encode_header(header) + body)  # never obfuscated over TLS (sec. 4 para 3)
    await writer.drain()


async def tls_receive(reader):
    header = hdr.decode_header(await asyncio.wait_for(reader.readexactly(hdr.HEADER_LENGTH), 5))
    return header, await reader.readexactly(header.length)


def tls_listener_requirements():
    from tacacs.tls import PSK_SUPPORTED

    return PSK_SUPPORTED


async def test_tls_listener():
    """RFC 9887: a TLS 1.3 listener needs no client secret, never obfuscates, flag always set."""
    if not tls_listener_requirements():
        pytest.skip("the PSK handshake used here needs Python 3.13 (ssl PSK callbacks)")
    from tacacs.tls import psk_server_context

    # no secret is configured for any client: over TLS none is needed
    p = StaticPolicy(SecretStore(), users={b"alice": b"wonderland"}, allowed=frozenset({b"show"}))
    server = await start_server(
        "127.0.0.1", 0, p, ssl_context=psk_server_context({TLS_IDENTITY: TLS_KEY})
    )
    port = server.sockets[0].getsockname()[1]
    async with server:
        reader, writer = await tls_connect(port)
        start = authenticate_start("alice", "tty1", "127.0.0.1")
        await tls_send(writer, PacketType.AUTHEN, 0xBBBB0001, 1, start.encode())
        header, body = await tls_receive(reader)
        assert header.unencrypted  # the reply carries the flag too, and the body is plain text
        assert AuthenReply.decode(body).status == AuthenStatus.GETPASS
        await tls_send(
            writer, PacketType.AUTHEN, 0xBBBB0001, 3, AuthenContinue(b"wonderland").encode()
        )
        header, body = await tls_receive(reader)
        assert header.unencrypted
        assert AuthenReply.decode(body).status == AuthenStatus.PASS
        writer.close()
        # authorization on a fresh connection
        reader, writer = await tls_connect(port)
        await tls_send(
            writer, PacketType.AUTHOR, 2, 1, authorize_command("alice", "show", ["ip"]).encode()
        )
        header, body = await tls_receive(reader)
        assert header.unencrypted
        assert AuthorReply.decode(body).status == AuthorStatus.PASS_ADD
        writer.close()


async def test_tls_listener_answers_error_and_ends_the_session_without_the_flag():
    """RFC 9887 sec. 4 para 5: no unencrypted flag over TLS is answered with ERROR, flag set, then closed."""
    if not tls_listener_requirements():
        pytest.skip("the PSK handshake used here needs Python 3.13 (ssl PSK callbacks)")
    from tacacs.tls import psk_server_context

    server = await start_server(
        "127.0.0.1", 0, StaticPolicy(SecretStore()),
        ssl_context=psk_server_context({TLS_IDENTITY: TLS_KEY}),
    )  # fmt: skip
    port = server.sockets[0].getsockname()[1]
    async with server:
        reader, writer = await tls_connect(port)
        start = authenticate_start("alice", "tty1", "127.0.0.1")
        await tls_send(writer, PacketType.AUTHEN, 9, 1, start.encode(), flags=0)
        header, body = await tls_receive(reader)
        assert header.unencrypted
        assert AuthenReply.decode(body).status == AuthenStatus.ERROR
        assert await asyncio.wait_for(reader.read(1), 5) == b""  # the session is terminated
        writer.close()
        reader, writer = await tls_connect(port)
        await tls_send(
            writer, PacketType.ACCT, 10, 1,
            account_command("alice", "show", 1, flags=AcctFlag.STOP).encode(), flags=0,
        )  # fmt: skip
        header, body = await tls_receive(reader)
        assert AcctReply.decode(body).status == AcctStatus.ERROR
        writer.close()


async def test_tls_listener_refuses_a_context_below_tls_13():
    import ssl

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises(ValueError, match=r"TLS 1.3"):
        await start_server("127.0.0.1", 0, StaticPolicy(SecretStore()), ssl_context=context)


def test_secret_lifetime_and_complexity():
    """RFC 8907 sec. 10.5.1: track secret key lifetimes and notify; policy for minimum complexity."""
    from datetime import UTC, datetime, timedelta

    from tacacs.server import SecretPolicy, SecretPolicyError

    now = [datetime(2026, 1, 1, tzinfo=UTC)]
    rule = SecretPolicy(min_length=20, min_classes=3, max_age=timedelta(days=90))
    store = SecretStore(policy=rule, clock=lambda: now[0])
    strong = b"Correct-Horse-Battery-9"  # lower, upper, digit, other; 23 octets
    store.add("10.0.0.1", strong)
    assert store.lookup("10.0.0.1") == strong
    # complexity: too short, too few character classes; the refusal names the rule, not the secret
    for weak, reason in (
        (b"Short-1A", "shorter than 20"),
        (b"a" * 40, "3 of the 4 character classes"),
    ):
        with pytest.raises(SecretPolicyError, match=reason) as refused:
            store.add("10.0.0.2", weak)
        assert weak.decode() not in str(refused.value)
    assert store.lookup("10.0.0.2") is None  # a refused secret is not stored
    assert rule.violations(strong) == []
    assert len(rule.violations(b"a")) == 2
    # lifetime: nothing to report while young, a notice per old secret afterwards, without the secret
    assert store.expired() == []
    assert not any("older than" in w for w in store.warnings())
    now[0] += timedelta(days=89)
    store.add("10.0.0.3", strong + b"x", set_at=now[0])  # a newer secret for another client
    assert store.expired() == []
    now[0] += timedelta(days=2)
    assert store.expired() == ["10.0.0.1/32"]
    notice = " ".join(w for w in store.warnings() if "older than" in w)
    assert "10.0.0.1/32" in notice
    assert "10.0.0.3" not in notice
    assert "Correct" not in notice
    # replacing the secret restarts the clock
    store.add("10.0.0.1", strong + b"y")
    assert store.expired() == []
    # no policy, no rule: the store keeps its old behaviour
    assert SecretStore({"10.0.0.9": b"x"}).expired() == []
    with pytest.raises(ValueError, match="min_classes"):
        SecretPolicy(min_classes=5)
