"""REST client for the hosted managed-PKI service.

The hosted service mirrors :class:`~c2pa_health_enterprise.pki.ca.ManagedCertificateAuthority`
operations. Private keys are generated on-device and never leave it: the client sends a CSR
and receives a certificate chain.
"""

from __future__ import annotations

from dataclasses import dataclass

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


@dataclass(frozen=True)
class EnrolledCredential:
    device_id: str
    private_key: ec.EllipticCurvePrivateKey
    certificate_chain: list[x509.Certificate]


class PKIServiceClient:
    """Client for provisioning device credentials from the managed CA service."""

    def __init__(self, base_url: str, api_key: str, *, timeout: float = 30.0) -> None:
        self._client = httpx.Client(
            base_url=base_url,
            headers={"X-API-Key": api_key},
            timeout=timeout,
        )

    def enroll_device(self, device_id: str) -> EnrolledCredential:
        """Generate a key on-device, submit a CSR, and receive the signed chain."""
        private_key = ec.generate_private_key(ec.SECP256R1())
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, device_id)]))
            .sign(private_key, hashes.SHA256())
        )
        response = self._client.post(
            "/v1/devices/enroll",
            json={
                "device_id": device_id,
                "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode("utf-8"),
            },
        )
        response.raise_for_status()
        chain_pem: str = response.json()["certificate_chain_pem"]
        chain = x509.load_pem_x509_certificates(chain_pem.encode("utf-8"))
        return EnrolledCredential(
            device_id=device_id, private_key=private_key, certificate_chain=chain
        )

    def revoke_device(self, device_id: str, reason: str = "unspecified") -> None:
        response = self._client.post(
            "/v1/devices/revoke", json={"device_id": device_id, "reason": reason}
        )
        response.raise_for_status()

    def trust_anchor_pem(self) -> str:
        response = self._client.get("/v1/trust-anchor")
        response.raise_for_status()
        return response.json()["trust_anchor_pem"]

    def close(self) -> None:
        self._client.close()
