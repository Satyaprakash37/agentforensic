"""Ed25519 key management and signing helpers."""

from __future__ import annotations

import hashlib
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def _default_keys_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "evidence" / "keys"


def _key_id(public_key: Ed25519PublicKey) -> str:
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(public_bytes).hexdigest()[:16]


def load_or_create_keypair(
    keys_dir: str | Path | None = None,
) -> tuple[Ed25519PrivateKey, Ed25519PublicKey, str]:
    """Load a PEM keypair or create it in the requested directory."""
    directory = Path(keys_dir) if keys_dir is not None else _default_keys_dir()
    private_path = directory / "ed25519_private.pem"
    public_path = directory / "ed25519_public.pem"
    directory.mkdir(parents=True, exist_ok=True)

    if private_path.exists() != public_path.exists():
        raise FileNotFoundError(
            f"Expected both Ed25519 key files in {directory}; found only one"
        )

    if private_path.exists():
        private_key = serialization.load_pem_private_key(
            private_path.read_bytes(),
            password=None,
        )
        if not isinstance(private_key, Ed25519PrivateKey):
            raise TypeError(f"{private_path} does not contain an Ed25519 key")
        public_key = serialization.load_pem_public_key(public_path.read_bytes())
        if not isinstance(public_key, Ed25519PublicKey):
            raise TypeError(f"{public_path} does not contain an Ed25519 key")
        derived_public_key = private_key.public_key()
        if _key_id(derived_public_key) != _key_id(public_key):
            raise ValueError("Ed25519 private and public key files do not match")
    else:
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()
        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        private_path.write_bytes(private_bytes)
        private_path.chmod(0o600)
        public_path.write_bytes(public_bytes)

    return private_key, public_key, _key_id(public_key)


def sign_bytes(
    data: bytes,
    private_key: Ed25519PrivateKey | None = None,
) -> str:
    """Sign bytes with an Ed25519 private key and return hexadecimal output."""
    if private_key is None:
        private_key, _, _ = load_or_create_keypair()
    return private_key.sign(data).hex()


def verify_signature(
    data: bytes,
    signature_hex: str,
    public_key: Ed25519PublicKey,
) -> bool:
    """Return whether an Ed25519 signature matches the given bytes."""
    try:
        signature = bytes.fromhex(signature_hex)
        public_key.verify(signature, data)
    except (InvalidSignature, ValueError):
        return False
    return True
