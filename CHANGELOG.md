# Changelog

The format follows Keep a Changelog, and this project adheres to Semantic Versioning.

## Unreleased

The package is no longer a shell. The header, obfuscation and every body codec, the single-connection
session rules, a test-fixture server, the RFC 9887 TLS transport and an ASCII-login client driver
(`client.login()`, with backup servers and timeouts) are built, and [ROADMAP.md](ROADMAP.md) lists what is left.

### Added

- RFC 8907 header (`header.decode_header`, `encode_header`, `check_header`), the section 4.5 body obfuscation
  and the authentication, authorization and accounting body codecs, with erratum 7754 applied.
- `session.Connection` (single-connection mode, sequence numbers, completion and error handling) and a
  test-fixture server, `server.serve()`, with a pluggable policy, a secret per client address or network
  (a client without a secret gets no answer, a wrong secret is answered ERROR and ends the connection),
  refusal of the unencrypted flag unless the operator sets `allow_unencrypted`, and a TLS listener. The
  fixture is not production AAA.
- RFC 9887 TLS: `tls.tls_client_context`, `tls.tls_server_context`, `tls.connect_tls` (TLS 1.3 minimum, a
  context below that is refused), certificate identity for the client and the server (`tacacs.identity`,
  `ClientRule`), and `tls.psk_client_context` and `psk_server_context` on Python 3.13 or newer. On Python 3.12
  the PSK functions raise `tls.PskUnavailableError` and never fall back to certificates.

### Changed

- Default change, resource limits (round 17; RFC 8907 section 4.3 requires a server to time out an idle
  connection): the server closes a connection after `idle_timeout=300.0` seconds without a complete header or
  body, serves at most `max_connections=1024` connections at once and closes the excess unanswered, and
  `Connection` allows `max_active_sessions=64` open sessions at once. Pass `None` to `idle_timeout` or
  `max_connections` to turn that limit off. All three numbers are this library's policy, not RFC values. There
  is still no per-address connection cap, so one host can hold every slot.
- `Connection` no longer keeps every finished session for the life of the connection. It drops the session and
  remembers its id in a bounded memory of 1024, so reuse of a recent id is still refused and an id older than
  the last 1024 finished sessions is no longer remembered.
- The fixture's password check uses `hmac.compare_digest`.

## 0.0.0 - 2026-11-05

### Added

- Package skeleton, obligation matrix and CI gates for tacacs.
- `tacacs.apps` namespace reserved for composition that is not protocol behaviour.
