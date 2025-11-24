from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

# Load secret key from environment variable (must be 32 bytes for AES-256)
AES_KEY = os.environ.get("BIO_AES_KEY")
if AES_KEY:
    AES_KEY = AES_KEY.encode()[:32]
else:
    # For demo only; in production, load from secure vault
    AES_KEY = os.urandom(32)


def encrypt_bio(plaintext: str) -> bytes:
    """
    Encrypt a string using AES-GCM
    Returns bytes to store in DB
    """
    aesgcm = AESGCM(AES_KEY)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return nonce + ct  # prepend nonce for decryption


def decrypt_bio(ciphertext: bytes) -> str:
    """
    Decrypt AES-GCM encrypted data from DB
    """
    nonce = ciphertext[:12]
    ct = ciphertext[12:]
    aesgcm = AESGCM(AES_KEY)
    plaintext = aesgcm.decrypt(nonce, ct, None)
    return plaintext.decode("utf-8")
