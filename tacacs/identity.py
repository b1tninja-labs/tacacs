"""Client identity from the certificate, server side (RFC 9887 sec. 3.4.2).

After the TLS handshake has validated the client's certificate path (sec. 3.4, done by the ``ssl``
context from :func:`tacacs.tls.tls_server_context`), the server still has to decide "that the client
is a valid source for the received certificate and that it is permitted access to TACACS+". Sec. 3.4.2
makes the fields used for that configurable and requires two methods:

* network-address-based validation as in RFC 5425 sec. 5.2, which lets an implementation match a
  locally configured IP address against an ``iPAddress`` in the subjectAltName extension; here the
  configured address must also be the connection's source address, which is what makes the client
  "a valid source for the received certificate";
* a shared identity in the subjectAltName, where "matching of dNSName and iPAddress MUST be
  supported" and the client's network location can change without a new certificate.

A :class:`ClientRule` is one configured client. With both ``address`` and ``identity`` set, both
must match. A rule that sets neither is refused when it is made: a rule that matches anything would
turn the identity check into a no-op.

What is deliberately not done: the subject common name is never consulted (sec. 3.4.2 names the
subjectAltName; RFC 5425 sec. 5.2 only says SHOULD for it); the other subjectAltName types of
RFC 5280 sec. 4.2.1.6 (which sec. 3.4.2 makes optional) are not matched; a wildcard in a certificate
dNSName is not expanded, so ``*.example.com`` matches only a configured identity that is literally
``*.example.com``, which the rule refuses to take (sec. 3.4.2 gives wildcard guidance for server
identities only); and a configured name must be ASCII, so an internationalised name has to be given
as its A-label. The certificate comes from ``SSLObject.getpeercert()``, which is only filled after
the ``ssl`` module has verified the chain.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

__all__ = ["CertificateNames", "ClientRule", "certificate_names", "identify_client"]

_IP = ipaddress.IPv4Address | ipaddress.IPv6Address


def _ip(text: str) -> _IP:
    address = ipaddress.ip_address(text.split("%", 1)[0])
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped  # a dual-stack listener reports ::ffff:a.b.c.d for IPv4 peers
    return address


def _dns(text: str) -> str:
    return text.rstrip(".").lower()


def _parse_identity(identity: str) -> _IP | str:
    """An address, or a lower-case DNS name; anything else a client rule cannot hold."""
    try:
        return ipaddress.ip_address(identity)
    except ValueError:
        pass
    text = _dns(identity)
    if not text or not text.isascii() or "*" in text or any(c.isspace() for c in text):
        raise ValueError(
            "an identity is an IP address or an ASCII DNS name with no wildcard; "
            "give an internationalised name as its A-label"
        )
    return text


@dataclass(frozen=True)
class CertificateNames:
    """The dNSName and iPAddress entries of a certificate's subjectAltName."""

    dns: frozenset[str]
    ips: frozenset[_IP]


def certificate_names(certificate: Mapping[str, Any] | None) -> CertificateNames:
    """The names in a certificate as ``SSLObject.getpeercert()`` returns it (RFC 5280 sec. 4.2.1.6).

    ``None`` (a peer that sent no certificate, as with a PSK connection) and a certificate without
    the extension both give no names. An ``iPAddress`` that does not parse is skipped rather than
    guessed at; the other entry types are ignored.
    """
    dns: set[str] = set()
    ips: set[_IP] = set()
    for kind, value in (certificate or {}).get("subjectAltName", ()):
        if kind == "DNS":
            dns.add(_dns(value))
        elif kind == "IP Address":
            try:
                ips.add(ipaddress.ip_address(value))
            except ValueError:
                continue
    return CertificateNames(frozenset(dns), frozenset(ips))


@dataclass(frozen=True)
class ClientRule:
    """How one configured client is recognised by its certificate (RFC 9887 sec. 3.4.2).

    ``address``: network-address-based. The client's source address must equal it and the
    certificate must carry it as an ``iPAddress``. ``identity``: a shared identity, a DNS name
    (compared without case and without a trailing dot) or an IP address, which must be a
    ``dNSName`` or ``iPAddress`` of the certificate. ``name`` is the caller's label for the client.
    """

    address: str | None = None
    identity: str | None = None
    name: str = ""

    def __post_init__(self) -> None:
        if self.address is None and self.identity is None:
            raise ValueError("a client rule needs an address, an identity, or both")
        if self.address is not None:
            _ip(self.address)  # ValueError for text that is not an address
        if self.identity is not None:
            _parse_identity(self.identity)

    def matches(self, names: CertificateNames, peer_address: str | None) -> bool:
        """Whether this client's certificate names and source address satisfy the rule."""
        if self.address is not None:
            wanted = _ip(self.address)
            if peer_address is None or _ip(peer_address) != wanted or wanted not in names.ips:
                return False
        if self.identity is not None:
            identity = _parse_identity(self.identity)
            if isinstance(identity, str):
                return identity in names.dns
            return identity in names.ips
        return True


def identify_client(
    rules: Iterable[ClientRule], certificate: Mapping[str, Any] | None, peer_address: str | None
) -> ClientRule | None:
    """The first rule the client satisfies, or ``None`` (RFC 9887 sec. 3.4.2).

    ``certificate`` is the validated peer certificate as ``getpeercert()`` returns it and
    ``peer_address`` the connection's source address. No certificate, or no rule, gives ``None``.
    """
    if certificate is None:
        return None
    names = certificate_names(certificate)
    for rule in rules:
        if rule.matches(names, peer_address):
            return rule
    return None
