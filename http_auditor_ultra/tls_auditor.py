"""TLS audit: negotiated protocol/cipher, certificate assessment, weak
protocol probing (TLS 1.0 / 1.1), and — where the runtime exposes it — the
negotiated key-exchange group (post-quantum signal).

Implemented with the stdlib ``ssl`` module in worker threads; every failure
degrades to a warning finding instead of an exception.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from http_auditor_ultra.client import env_proxy_url
from http_auditor_ultra.utils import Finding

logger = logging.getLogger(__name__)

REF_TLS = "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"


@dataclass
class TlsResult:
    findings: list[Finding] = field(default_factory=list)
    details: dict = field(default_factory=dict)


def _cert_expiry_days(cert: dict) -> int | None:
    not_after = cert.get("notAfter")
    if not not_after:
        return None
    try:
        parsed = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return None
    parsed = parsed.replace(tzinfo=timezone.utc)
    return (parsed - datetime.now(timezone.utc)).days


def assess_certificate(cert: dict, der: bytes | None) -> tuple[list[Finding], dict]:
    """Assess a peer certificate (``getpeercert`` dict + DER bytes)."""
    findings: list[Finding] = []
    details: dict = {}

    subject = dict(x[0] for x in cert.get("subject", ()) if x)
    issuer = dict(x[0] for x in cert.get("issuer", ()) if x)
    details["subject"] = subject.get("commonName")
    details["issuer"] = issuer.get("organizationName") or issuer.get("commonName")
    sans = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]
    details["sans"] = sans

    days = _cert_expiry_days(cert)
    details["days_until_expiry"] = days
    if days is not None:
        if days < 0:
            findings.append(Finding(
                module="tls", title="TLS certificate has expired",
                severity="critical",
                evidence=f"Certificate expired {-days} day(s) ago (notAfter="
                         f"{cert.get('notAfter')}).",
                remediation="Renew the certificate immediately and automate "
                            "renewal (e.g. ACME/Let's Encrypt).",
                reference=REF_TLS,
            ))
        elif days < 15:
            findings.append(Finding(
                module="tls", title="TLS certificate expires within 15 days",
                severity="high",
                evidence=f"{days} day(s) until expiry.",
                remediation="Renew now and automate renewal.",
                reference=REF_TLS,
            ))
        elif days < 30:
            findings.append(Finding(
                module="tls", title="TLS certificate expires within 30 days",
                severity="medium",
                evidence=f"{days} day(s) until expiry.",
                remediation="Schedule renewal; prefer automated ACME renewal.",
                reference=REF_TLS,
            ))

    if subject and subject == issuer:
        findings.append(Finding(
            module="tls", title="TLS certificate appears self-signed",
            severity="medium",
            evidence=f"Issuer == subject ({subject.get('commonName')}).",
            remediation="Use a certificate from a publicly trusted CA for "
                        "production services.",
            reference=REF_TLS,
        ))

    if der:
        try:
            parsed = x509.load_der_x509_certificate(der)
            hash_alg = parsed.signature_hash_algorithm
            details["signature_algorithm"] = (
                f"{parsed.signature_algorithm_oid._name} ({hash_alg.name})"
                if hash_alg else parsed.signature_algorithm_oid._name
            )
            if hash_alg and hash_alg.name.lower() in ("md5", "sha1"):
                findings.append(Finding(
                    module="tls", title="Certificate uses a weak signature algorithm",
                    severity="high",
                    evidence=f"Signature hash algorithm: {hash_alg.name}.",
                    remediation="Re-issue the certificate with SHA-256 or stronger.",
                    reference=REF_TLS,
                ))
            public_key = parsed.public_key()
            if isinstance(public_key, rsa.RSAPublicKey):
                details["key"] = f"RSA {public_key.key_size}-bit"
                if public_key.key_size < 2048:
                    findings.append(Finding(
                        module="tls", title="RSA key is smaller than 2048 bits",
                        severity="high",
                        evidence=f"RSA key size: {public_key.key_size} bits.",
                        remediation="Use at least a 2048-bit RSA key (3072+ preferred).",
                        reference=REF_TLS,
                    ))
            elif isinstance(public_key, ec.EllipticCurvePublicKey):
                details["key"] = f"EC {public_key.curve.name}"
                if public_key.curve.key_size < 256:
                    findings.append(Finding(
                        module="tls", title="EC key is smaller than 256 bits",
                        severity="medium",
                        evidence=f"Curve: {public_key.curve.name}.",
                        remediation="Use P-256 or stronger curves.",
                        reference=REF_TLS,
                    ))
        except Exception as exc:  # parsing must never kill the audit
            logger.debug("certificate parse failed: %s", exc)
    return findings, details


def _open_socket(host: str, port: int, timeout: float) -> socket.socket:
    """Open a TCP connection, tunnelling via HTTP CONNECT when a proxy is
    configured in the environment (corporate/sandbox egress)."""
    proxy = env_proxy_url()
    if not proxy:
        return socket.create_connection((host, port), timeout=timeout)
    parsed = urlparse(proxy)
    if parsed.scheme not in ("http", None) or not parsed.hostname:
        return socket.create_connection((host, port), timeout=timeout)
    proxy_port = parsed.port or 3128
    sock = socket.create_connection((parsed.hostname, proxy_port), timeout=timeout)
    auth = ""
    if parsed.username:
        credentials = f"{parsed.username}:{parsed.password or ''}".encode()
        auth = "Proxy-Authorization: Basic " + \
            base64.b64encode(credentials).decode() + "\r\n"
    request = (
        f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}\r\n"
    ).encode()
    sock.sendall(request)
    buffer = b""
    while b"\r\n\r\n" not in buffer:
        chunk = sock.recv(4096)
        if not chunk:
            sock.close()
            raise ConnectionError("proxy closed the CONNECT tunnel")
        buffer += chunk
    status_line = buffer.split(b"\r\n", 1)[0].decode("latin-1")
    if " 200" not in status_line:
        sock.close()
        raise ConnectionError(f"proxy CONNECT failed: {status_line}")
    return sock


def _handshake(host: str, port: int, timeout: float,
               min_version: ssl.TLSVersion | None = None,
               max_version: ssl.TLSVersion | None = None,
               verify: bool = True) -> dict:
    """One blocking TLS handshake; returns negotiated parameters."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if verify:
        context.load_default_certs()
    else:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if min_version is not None:
        context.minimum_version = min_version
    if max_version is not None:
        context.maximum_version = max_version
    with _open_socket(host, port, timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            info = {
                "version": tls.version(),
                "cipher": tls.cipher(),
                "cert": tls.getpeercert(),
                "der": tls.getpeercert(binary_form=True),
                "group": None,
            }
            # Negotiated key-exchange group is not exposed by CPython's ssl
            # module; check defensively for builds/alternatives that offer it.
            for attr in ("group", "negotiated_group"):
                getter = getattr(tls, attr, None)
                if callable(getter):
                    try:
                        info["group"] = getter()
                    except Exception:
                        pass
            return info


async def audit_tls(host: str, port: int = 443, timeout: float = 10.0) -> TlsResult:
    """Run the full TLS audit for *host* (never raises)."""
    result = TlsResult()
    result.details["openssl"] = ssl.OPENSSL_VERSION
    try:
        info = await asyncio.to_thread(_handshake, host, port, timeout)
    except Exception as exc:
        try:
            info = await asyncio.to_thread(
                _handshake, host, port, timeout, verify=False
            )
            result.findings.append(Finding(
                module="tls", title="Certificate failed validation on first handshake",
                severity="medium",
                evidence=f"Verified handshake failed ({exc}); audited with an "
                         "unverified connection instead.",
                remediation="Fix the certificate chain (expiry, hostname, or "
                            "missing intermediates).",
                reference=REF_TLS,
            ))
        except Exception as exc2:
            result.findings.append(Finding(
                module="tls", title="Could not establish a TLS connection",
                severity="medium",
                evidence=f"{type(exc2).__name__}: {exc2}",
                remediation="Check that the service offers TLS on this port.",
                reference=REF_TLS,
                confidence="medium",
            ))
            return result

    version = info.get("version")
    cipher = info.get("cipher") or (None, None, None)
    result.details["negotiated_version"] = version
    result.details["negotiated_cipher"] = cipher[0]
    result.details["negotiated_group"] = info.get("group")

    if version in ("TLSv1", "TLSv1.1"):
        result.findings.append(Finding(
            module="tls", title=f"Negotiated obsolete protocol {version}",
            severity="high",
            evidence=f"The server negotiated {version} with cipher {cipher[0]}.",
            remediation="Disable TLS 1.0/1.1; require TLS 1.2 or newer.",
            reference=REF_TLS,
        ))
    elif version == "TLSv1.3":
        result.findings.append(Finding(
            module="tls", title="TLS 1.3 negotiated",
            severity="info",
            evidence=f"TLS 1.3 with cipher {cipher[0]}.",
            remediation="",
        ))
        group = info.get("group")
        if group and "MLKEM" in str(group).upper():
            result.findings.append(Finding(
                module="tls", title="Post-quantum key exchange negotiated",
                severity="info",
                evidence=f"Negotiated group: {group} (hybrid post-quantum).",
                remediation="",
            ))
        elif group:
            result.details["group_note"] = f"negotiated group {group} (classical)"
    cipher_name = (cipher[0] or "").upper()
    if any(token in cipher_name for token in ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5")):
        result.findings.append(Finding(
            module="tls", title="Weak cipher suite negotiated",
            severity="high",
            evidence=f"Cipher: {cipher[0]}.",
            remediation="Restrict the server to modern AEAD cipher suites.",
            reference=REF_TLS,
        ))

    cert_findings, cert_details = assess_certificate(info.get("cert") or {}, info.get("der"))
    result.findings.extend(cert_findings)
    result.details["certificate"] = cert_details

    # Weak-protocol acceptance probes (TLS 1.0 / 1.1 only — 1.2 is the floor).
    for label, version_enum in (("TLS 1.0", ssl.TLSVersion.TLSv1),
                                ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            await asyncio.to_thread(
                _handshake, host, port, timeout,
                min_version=version_enum, max_version=version_enum, verify=False,
            )
            accepted = True
        except Exception:
            accepted = False
        result.details[f"accepts_{label.replace(' ', '_').replace('.', '')}"] = accepted
        if accepted:
            result.findings.append(Finding(
                module="tls", title=f"Server still accepts {label}",
                severity="medium",
                evidence=f"A {label}-only handshake completed successfully.",
                remediation=f"Disable {label} on the server (PCI DSS and modern "
                            "baselines require TLS 1.2+).",
                reference=REF_TLS,
            ))
    return result
