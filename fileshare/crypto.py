"""
Cryptographic engine for the Secure File Sharing System.

Implements envelope encryption using AES-256-GCM (Galois/Counter Mode):
1. Each uploaded file is encrypted with its own random 256-bit Data Encryption Key (DEK)
   and a unique 96-bit (12-byte) nonce.
2. A SHA-256 digest of the original plaintext is stored for post-decryption verification.
3. The file's DEK is wrapped (encrypted) with the server's 256-bit Master Key (KEK)
   before being persisted to the database.
"""

import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings

NONCE_SIZE_BYTES = 12  # Standard 96-bit nonce for AES-GCM


def get_master_key() -> bytes:
    """
    Return the 256-bit Master Key (KEK) used to wrap per-file AES keys.

    Reads settings.MASTER_ENCRYPTION_KEY as 64-char hex or base64-encoded 32 bytes;
    otherwise hashes the configured string or Django SECRET_KEY with SHA-256.
    """
    configured_key = getattr(settings, 'MASTER_ENCRYPTION_KEY', None)
    if isinstance(configured_key, str) and configured_key:
        try:
            if len(configured_key) == 64:
                return bytes.fromhex(configured_key)
            decoded = base64.b64decode(configured_key)
            if len(decoded) == 32:
                return decoded
        except ValueError:
            pass
        return hashlib.sha256(configured_key.encode('utf-8')).digest()

    return hashlib.sha256(settings.SECRET_KEY.encode('utf-8')).digest()


def generate_file_key() -> bytes:
    """Generate a cryptographically secure 256-bit (32-byte) AES key."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_data(data: bytes, key: bytes | None = None) -> dict:
    """
    Encrypt raw bytes with AES-256-GCM.

    Returns a dictionary containing:
        - ciphertext: encrypted payload with trailing 16-byte authentication tag
        - nonce: 12-byte random initialization vector
        - key: 32-byte AES key used for encryption
        - sha256: hex SHA-256 digest of the original plaintext
    """
    if key is None:
        key = generate_file_key()

    nonce = os.urandom(NONCE_SIZE_BYTES)
    ciphertext = AESGCM(key).encrypt(nonce, data, associated_data=None)
    sha256_hash = hashlib.sha256(data).hexdigest()

    return {
        'ciphertext': ciphertext,
        'nonce': nonce,
        'key': key,
        'sha256': sha256_hash,
    }


def decrypt_data(ciphertext: bytes, key: bytes, nonce: bytes, expected_hash: str | None = None) -> bytes:
    """
    Decrypt AES-256-GCM ciphertext and verify its authentication tag.

    If expected_hash is provided, verifies the SHA-256 digest of the plaintext
    to confirm bit-level integrity before returning the bytes.
    """
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, associated_data=None)

    if expected_hash:
        actual_hash = hashlib.sha256(plaintext).hexdigest()
        if actual_hash.lower() != expected_hash.lower():
            raise ValueError("Data integrity verification failed: SHA-256 mismatch.")

    return plaintext


def encrypt_file_key(file_key: bytes) -> tuple[str, str]:
    """
    Wrap (encrypt) a 256-bit file AES key with the Master Key.

    Returns (encrypted_key_b64, nonce_b64) suitable for database storage.
    """
    nonce = os.urandom(NONCE_SIZE_BYTES)
    encrypted_key = AESGCM(get_master_key()).encrypt(nonce, file_key, associated_data=None)
    return (
        base64.b64encode(encrypted_key).decode('utf-8'),
        base64.b64encode(nonce).decode('utf-8'),
    )


def decrypt_file_key(encrypted_key_b64: str, nonce_b64: str) -> bytes:
    """Unwrap (decrypt) a base64-encoded file AES key using the Master Key."""
    encrypted_key = base64.b64decode(encrypted_key_b64)
    nonce = base64.b64decode(nonce_b64)
    return AESGCM(get_master_key()).decrypt(nonce, encrypted_key, associated_data=None)
