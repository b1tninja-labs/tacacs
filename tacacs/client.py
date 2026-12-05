"""The asyncio client driver: ASCII login over TCP or TLS, with backup servers and timeouts.

``login`` is the client half of RFC 8907 sec. 5.4.2.1 on top of ``session.Connection``: it opens a
connection (TCP with the obfuscation of sec. 4.5, or TLS 1.3 under RFC 9887 where no secret is used
and every packet carries the unencrypted flag), sends the START, answers GETUSER and GETPASS, and
applies ``classify_reply``. Authorization and accounting drivers are not built yet.
"""

from __future__ import annotations

import asyncio
import ssl
from collections.abc import Sequence
from dataclasses import dataclass

from .body import (
    CONTINUE_FLAG_ABORT,
    AuthenContinue,
    AuthenReply,
    AuthenStatus,
    BodyError,
    authenticate_start,
)
from .header import (
    FLAG_UNENCRYPTED,
    HEADER_LENGTH,
    Header,
    HeaderError,
    PacketType,
    check_header,
    decode_header,
    encode_header,
    new_session_id,
)
from .obfuscation import ObfuscationError, deobfuscate, obfuscate
from .session import Connection, ReplyKind, SessionError, classify_reply
from .tls import TLS_PORT, TlsPolicyError, check_tls_header, connect_tls

__all__ = [
    "TAC_PLUS_PORT",
    "AuthResult",
    "ClientError",
    "NoServerAnswered",
    "login",
]

TAC_PLUS_PORT = 49
"""RFC 8907 sec. 3.1: the TCP server port allocated to TACACS+."""

MAX_PROMPTS = 6
"""How many GETUSER, GETPASS or GETDATA requests one login answers before it aborts the session.
Library policy: sec. 5.4.2.1 says the server MUST limit retries and recommends three attempts, so a
server that keeps asking is not following it; the number is a bound, not an RFC value."""

Address = str | tuple[str, int]


class ClientError(Exception):
    """A failure of the client driver, as opposed to an answer from a server."""


class NoServerAnswered(ClientError):  # noqa: N818 - states a condition, not a failure
    """Every server was tried and none gave a PASS or a FAIL (RFC 8907 sec. 4.4).

    ``errors`` holds one reason per server, in the order tried. The caller applies its local
    fallback, which sec. 4.4 leaves to the implementation.
    """

    def __init__(self, errors: list[str]) -> None:
        super().__init__("no TACACS+ server answered: " + "; ".join(errors))
        self.errors = errors


@dataclass(frozen=True)
class AuthResult:
    """The outcome of a login that a server completed with PASS or FAIL."""

    passed: bool
    status: int
    """The ``AuthenStatus`` of the final reply: PASS, or FAIL (which also stands for RESTART and
    FOLLOW, sec. 5.4.3, and for a session this client aborted)."""
    server_msg: bytes
    server: str
    """``host:port`` of the server that answered."""


class _ServerError(Exception):
    """This server cannot be used: it erred, broke a rule, or did not answer in time."""


def _split(server: Address, default_port: int) -> tuple[str, int]:
    return (server, default_port) if isinstance(server, str) else server


async def _ascii_login(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    secret: bytes | None,
    user: bytes,
    password: bytes,
    timeout: float | None,
    *,
    send_user: bool,
    port: str,
    rem_addr: str,
    address: str,
) -> AuthResult:
    tls = secret is None
    connection = Connection(client=True)
    session_id = new_session_id()
    seq = 0

    async def send(body: bytes) -> None:
        nonlocal seq
        seq += 1 if seq == 0 else 2
        flags = FLAG_UNENCRYPTED if tls else 0
        header = Header(0xC, 0, PacketType.AUTHEN, seq, flags, session_id, len(body))
        connection.sent(header)
        wire = body if secret is None else obfuscate(body, header, secret)
        writer.write(encode_header(header) + wire)
        await writer.drain()

    async def receive() -> AuthenReply:
        header = decode_header(await asyncio.wait_for(reader.readexactly(HEADER_LENGTH), timeout))
        check_header(header, from_client=False)
        body = await asyncio.wait_for(reader.readexactly(header.length), timeout)
        if secret is None:
            check_tls_header(header)  # RFC 9887 sec. 4: the flag is set on every packet
        elif header.unencrypted:
            raise _ServerError("the server sent the unencrypted flag over TCP")
        connection.received(header)
        return AuthenReply.decode(body if secret is None else deobfuscate(body, header, secret))

    start = authenticate_start(user if send_user else b"", port, rem_addr)
    await send(start.encode())
    prompts = 0
    while True:
        reply = await receive()
        kind = classify_reply(PacketType.AUTHEN, reply.status)
        if kind is ReplyKind.ERROR:  # sec. 4.4: behave as if the server could not be connected to
            raise _ServerError("the server answered ERROR")
        if kind is not ReplyKind.MORE:
            connection.complete(session_id, kind)
            # RESTART is not implemented here, so it is processed as FAIL (sec. 5.4.3 para 6)
            passed = kind is ReplyKind.PASS
            status = AuthenStatus.PASS if passed else AuthenStatus.FAIL
            return AuthResult(passed, status, reply.server_msg, address)
        prompts += 1
        if prompts > MAX_PROMPTS or reply.status == AuthenStatus.GETDATA:
            # this login has nothing for GETDATA, and a server that keeps asking is not
            # limiting its retries: end the session (sec. 5.4.3) and report it as a FAIL
            await send(AuthenContinue(flags=CONTINUE_FLAG_ABORT).encode())
            return AuthResult(False, AuthenStatus.FAIL, reply.server_msg, address)
        answer = user if reply.status == AuthenStatus.GETUSER else password
        await send(AuthenContinue(answer).encode())


async def login(
    server: Address | Sequence[Address],
    secret: bytes | None,
    user: str | bytes,
    password: str | bytes,
    *,
    port: int | None = None,
    ssl_context: ssl.SSLContext | None = None,
    timeout: float | None = 10.0,
    send_user_in_start: bool = True,
    tty: str = "python",
    rem_addr: str = "",
) -> AuthResult:
    """Log ``user`` in with ASCII authentication, trying each server in turn (RFC 8907 sec. 5.4.2.1).

    ``server`` is one address or a sequence of them, each a host name or a ``(host, port)`` pair;
    the others are backups. A server that cannot be reached, does not answer within ``timeout``
    seconds (sec. 4.4: a server that connects and never responds), breaks the protocol, or answers
    ERROR is passed over for the next one, because sec. 4.4 says the client "MUST behave as if the
    server could not be connected to". A PASS or FAIL is an answer and ends the search. When all
    fail, ``NoServerAnswered`` carries one reason per server and never the secret.

    Without ``ssl_context`` the packets are obfuscated with ``secret`` (sec. 4.5), which is then
    required, and ``port`` defaults to 49 (sec. 3.1). With ``ssl_context`` the connection is
    TACACS+ over TLS 1.3 (RFC 9887: port 300, no obfuscation, the unencrypted flag on every packet)
    and ``secret`` is not used; give ``None``. The START carries the user name unless
    ``send_user_in_start`` is false, in which case the server asks for it with GETUSER. A
    conversation of more than ``MAX_PROMPTS`` requests is aborted and returned as a FAIL.
    ``tty`` and ``rem_addr`` fill the START's port and rem_addr fields (sec. 5.1).

    Raises:
        ValueError: no server given, or a TCP login with no secret.
        NoServerAnswered: every server was passed over.
    """
    servers = [server] if isinstance(server, str | tuple) else list(server)
    if not servers:
        raise ValueError("login needs at least one server")
    if ssl_context is None and not secret:
        raise ValueError("a TCP login needs the shared secret (sec. 4.5); use ssl_context for TLS")
    default_port = port if port is not None else (TLS_PORT if ssl_context else TAC_PLUS_PORT)
    user_octets = user.encode() if isinstance(user, str) else user
    password_octets = password.encode() if isinstance(password, str) else password
    errors: list[str] = []
    for entry in servers:
        host, number = _split(entry, default_port)
        label = f"{host}:{number}"
        writer: asyncio.StreamWriter | None = None
        try:
            if ssl_context is None:
                reader, opened = await asyncio.wait_for(
                    asyncio.open_connection(host, number), timeout
                )
            else:
                connection = await connect_tls(host, ssl_context, port=number, timeout=timeout)
                reader, opened = connection.reader, connection.writer
            writer = opened
            return await _ascii_login(
                reader, opened, None if ssl_context else secret, user_octets, password_octets,
                timeout, send_user=send_user_in_start, port=tty, rem_addr=rem_addr, address=label,
            )  # fmt: skip
        except (
            _ServerError, TlsPolicyError, HeaderError, SessionError, BodyError, ObfuscationError,
            asyncio.IncompleteReadError, TimeoutError, OSError,
        ) as error:  # fmt: skip
            errors.append(f"{label}: {type(error).__name__}: {error}")
        finally:
            if writer is not None:
                writer.close()
    raise NoServerAnswered(errors)
