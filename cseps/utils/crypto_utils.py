"""
CSePS Cryptographic Utilities

Core cryptographic primitives:
- SHA-256 hashing
- ECDSA signing/verification (P-256)
- ECIES encryption/decryption
- Shamir secret sharing (2,3)
- Key serialization/deserialization
"""

import os
import hashlib
import struct
from typing import Tuple, Dict, List, Any
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from cryptography.hazmat.backends import default_backend

from .exceptions import (
    EncryptionError, DecryptionError, SignatureError,
    SignatureVerificationError, KeyReconstructionError,
    InsufficientSharesError, KeyGenerationError
)


# ============================================================================
# HASHING UTILITIES
# ============================================================================

def sha256_hash(data: bytes) -> bytes:
    """
    Hash input data using SHA-256.

    Args:
        data: Bytes to hash

    Returns:
        SHA-256 hash as bytes (32 bytes)
    """
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """
    Hash input data using SHA-256 and return as hex string.

    Args:
        data: Bytes to hash

    Returns:
        SHA-256 hash as hex string (64 characters)
    """
    return hashlib.sha256(data).hexdigest()


# ============================================================================
# ECDSA SIGNING & VERIFICATION (P-256)
# ============================================================================

def generate_p256_keypair() -> Tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    """
    Generate an ECDSA P-256 (SECP256R1) keypair.

    Returns:
        Tuple of (private_key, public_key)

    Raises:
        KeyGenerationError: If key generation fails
    """
    try:
        private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        public_key = private_key.public_key()
        return private_key, public_key
    except Exception as e:
        raise KeyGenerationError(f"Failed to generate P-256 keypair: {str(e)}")


def ecdsa_sign(message: bytes, private_key: ec.EllipticCurvePrivateKey) -> Dict[str, str]:
    """
    Sign a message using ECDSA-SHA256 with P-256 private key.

    Args:
        message: Bytes to sign
        private_key: ECC private key

    Returns:
        Dict with 'r' and 's' signature components as hex strings

    Raises:
        SignatureError: If signing fails
    """
    try:
        # Sign message using ECDSA with SHA-256
        signature_der = private_key.sign(message, ec.ECDSA(hashes.SHA256()))

        # Parse DER format to extract r and s components
        # DER encoding: 0x30 [length] 0x02 [r_length] [r] 0x02 [s_length] [s]
        r, s = _parse_der_signature(signature_der)

        return {
            'r': r.hex(),
            's': s.hex()
        }
    except Exception as e:
        raise SignatureError(f"ECDSA signing failed: {str(e)}")


def ecdsa_verify(message: bytes, signature: Dict[str, str],
                public_key: ec.EllipticCurvePublicKey) -> bool:
    """
    Verify an ECDSA-SHA256 signature with P-256 public key.

    Args:
        message: Original message bytes
        signature: Dict with 'r' and 's' hex string components
        public_key: ECC public key

    Returns:
        True if signature is valid, False otherwise

    Raises:
        SignatureVerificationError: If verification process fails
    """
    try:
        r = bytes.fromhex(signature['r'])
        s = bytes.fromhex(signature['s'])

        # Reconstruct DER signature
        signature_der = _construct_der_signature(r, s)

        # Verify signature
        public_key.verify(signature_der, message, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception as e:
        if "verification failed" in str(e).lower():
            return False
        raise SignatureVerificationError(f"Signature verification error: {str(e)}")


# ============================================================================
# ECIES ENCRYPTION & DECRYPTION
# ============================================================================

def ecies_encrypt(plaintext: bytes, public_key: ec.EllipticCurvePublicKey) -> Dict[str, str]:
    """
    Encrypt plaintext using ECIES (Elliptic Curve Integrated Encryption Scheme).

    Uses:
    - Ephemeral ECDH key exchange
    - ConcatKDF for key derivation
    - AES-256-GCM for authenticated encryption

    Args:
        plaintext: Data to encrypt
        public_key: Recipient's ECC public key (P-256)

    Returns:
        Dict with:
        - 'ephemeral_pubkey': Ephemeral public key (PEM format)
        - 'ciphertext': Base64-encoded ciphertext
        - 'tag': Base64-encoded authentication tag

    Raises:
        EncryptionError: If encryption fails
    """
    try:
        # Generate ephemeral keypair
        ephemeral_private, ephemeral_public = generate_p256_keypair()

        # ECDH: derive shared secret
        shared_key = ephemeral_private.exchange(ec.ECDH(), public_key)

        # Key derivation using ConcatKDF (NIST SP 800-56A)
        kdf = ConcatKDFHash(
            algorithm=hashes.SHA256(),
            length=32,  # 256-bit key
            otherinfo=b'ECIES',
            backend=default_backend()
        )
        derived_key = kdf.derive(shared_key)

        # Generate IV and encrypt with AES-256-GCM
        iv = os.urandom(12)  # 96-bit IV for GCM
        cipher = Cipher(
            algorithms.AES(derived_key),
            modes.GCM(iv),
            backend=default_backend()
        )
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()

        # Serialize ephemeral public key
        ephemeral_pubkey_pem = ephemeral_public.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')

        # Combine IV + ciphertext for transmission
        encrypted_data = iv + ciphertext

        return {
            'ephemeral_pubkey': ephemeral_pubkey_pem,
            'ciphertext': encrypted_data.hex(),
            'tag': encryptor.tag.hex()
        }
    except Exception as e:
        raise EncryptionError(f"ECIES encryption failed: {str(e)}")


def ecies_decrypt(encrypted_dict: Dict[str, str],
                  private_key: ec.EllipticCurvePrivateKey) -> bytes:
    """
    Decrypt ECIES-encrypted data.

    Args:
        encrypted_dict: Dict with 'ephemeral_pubkey', 'ciphertext', 'tag'
        private_key: Recipient's ECC private key

    Returns:
        Plaintext bytes

    Raises:
        DecryptionError: If decryption fails
    """
    try:
        # Load ephemeral public key
        ephemeral_pubkey_pem = encrypted_dict['ephemeral_pubkey'].encode('utf-8')
        ephemeral_public = serialization.load_pem_public_key(
            ephemeral_pubkey_pem,
            backend=default_backend()
        )

        # ECDH: derive shared secret
        shared_key = private_key.exchange(ec.ECDH(), ephemeral_public)

        # Key derivation (same as encryption)
        kdf = ConcatKDFHash(
            algorithm=hashes.SHA256(),
            length=32,
            otherinfo=b'ECIES',
            backend=default_backend()
        )
        derived_key = kdf.derive(shared_key)

        # Extract IV and ciphertext
        encrypted_data = bytes.fromhex(encrypted_dict['ciphertext'])
        tag = bytes.fromhex(encrypted_dict['tag'])

        iv = encrypted_data[:12]
        ciphertext = encrypted_data[12:]

        # Decrypt with AES-256-GCM
        cipher = Cipher(
            algorithms.AES(derived_key),
            modes.GCM(iv, tag),
            backend=default_backend()
        )
        decryptor = cipher.decryptor()
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()

        return plaintext
    except Exception as e:
        import traceback
        traceback.print_exc()
        raise DecryptionError(f"ECIES decryption failed: {str(e)}")


# ============================================================================
# SHAMIR SECRET SHARING (2,3) - LAGRANGE INTERPOLATION
# ============================================================================

def shamir_split_secret(secret: bytes, threshold: int = 2,
                       shares: int = 3, prime: int = None) -> List[Dict[str, Any]]:
    """
    Split a secret into shares using Shamir's Secret Sharing (2,3).

    Uses polynomial f(x) = secret + a1*x where coefficients are random.
    Evaluates at x = 1, 2, 3 to create shares.

    Args:
        secret: Bytes to split (converted to int)
        threshold: Minimum shares needed (t=2)
        shares: Total number of shares (n=3)
        prime: Large prime for modular arithmetic (default: 2^256-1)

    Returns:
        List of dicts: [{'x': 1, 'y': hex}, {'x': 2, 'y': hex}, ...]

    Raises:
        ThresholdError: If share creation fails
    """
    try:
        # Convert secret bytes to integer
        secret_int = int.from_bytes(secret, 'big')

        # Use a large prime (2^256 - 2^224 + 2^192 + 2^128 - 1) for modular arithmetic
        if prime is None:
            prime = 2**256 - 189

        # Generate random coefficients for polynomial
        # f(x) = a0 + a1*x where a0 = secret
        coefficients = [secret_int]
        for _ in range(threshold - 1):
            coefficients.append(int.from_bytes(os.urandom(32), 'big') % prime)

        # Evaluate polynomial at x = 1, 2, ..., n
        result_shares = []
        for x in range(1, shares + 1):
            y = 0
            for i, coeff in enumerate(coefficients):
                y = (y + coeff * (x ** i)) % prime

            result_shares.append({
                'x': x,
                'y': y.to_bytes(32, 'big').hex()
            })

        return result_shares
    except Exception as e:
        raise ThresholdError(f"Shamir secret sharing failed: {str(e)}")


def shamir_reconstruct_secret(shares: List[Dict[str, Any]], prime: int = None) -> bytes:
    """
    Reconstruct secret from Shamir shares using Lagrange interpolation.

    Computes f(0) using Lagrange basis polynomials at x=0.

    Args:
        shares: List of dicts: [{'x': 1, 'y': hex}, {'x': 2, 'y': hex}]
        prime: Large prime used in secret sharing (must match split)

    Returns:
        Reconstructed secret as bytes

    Raises:
        InsufficientSharesError: If fewer than 2 shares provided
        KeyReconstructionError: If reconstruction fails
    """
    try:
        if len(shares) < 2:
            raise InsufficientSharesError(
                f"Need at least 2 shares, got {len(shares)}"
            )

        if prime is None:
            prime = 2**256 - 189

        # Extract (x, y) pairs
        points = []
        for share in shares:
            x = share['x']
            # if 'y' is a string, fromhex it
            y_val = share['y']
            if isinstance(y_val, str):
                y = int.from_bytes(bytes.fromhex(y_val), 'big')
            else:
                y = y_val
            points.append((x, y))

        secret = 0
        for i, (x_i, y_i) in enumerate(points):
            numerator = 1
            denominator = 1

            for j, (x_j, y_j) in enumerate(points):
                if i != j:
                    numerator = (numerator * (0 - x_j)) % prime
                    denominator = (denominator * (x_i - x_j)) % prime

            # Modular inverse of denominator
            # using pow(base, exp, mod)
            denominator_inv = pow(denominator, prime - 2, prime)
            
            # The lagrange basis value at x=0
            basis_value = (numerator * denominator_inv) % prime
            
            # Add to the secret
            secret = (secret + y_i * basis_value) % prime

        # Python handles negative modulo natively, but just to be sure:
        secret = (secret + prime) % prime

        return secret.to_bytes(32, 'big')
    except InsufficientSharesError:
        raise
    except Exception as e:
        raise KeyReconstructionError(f"Shamir reconstruction failed: {str(e)}")


# ============================================================================
# KEY SERIALIZATION/DESERIALIZATION
# ============================================================================

def private_key_to_pem(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    """Convert private key to PEM format."""
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )


def public_key_to_pem(public_key: ec.EllipticCurvePublicKey) -> bytes:
    """Convert public key to PEM format."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )


def pem_to_private_key(pem_data: bytes) -> ec.EllipticCurvePrivateKey:
    """Load private key from PEM format."""
    return serialization.load_pem_private_key(
        pem_data,
        password=None,
        backend=default_backend()
    )


def pem_to_public_key(pem_data: bytes) -> ec.EllipticCurvePublicKey:
    """Load public key from PEM format."""
    return serialization.load_pem_public_key(
        pem_data,
        backend=default_backend()
    )


# ============================================================================
# INTERNAL HELPERS: DER SIGNATURE PARSING
# ============================================================================

def _parse_der_signature(der_sig: bytes) -> Tuple[bytes, bytes]:
    """
    Parse DER-encoded ECDSA signature to extract r and s components.

    DER format: 0x30 [length] 0x02 [r_length] [r] 0x02 [s_length] [s]
    """
    # Skip SEQUENCE tag and length
    offset = 2

    # Parse r
    if der_sig[offset] != 0x02:
        raise ValueError("Invalid DER signature format")
    offset += 1
    r_length = der_sig[offset]
    offset += 1
    r = der_sig[offset:offset + r_length]
    offset += r_length

    # Parse s
    if der_sig[offset] != 0x02:
        raise ValueError("Invalid DER signature format")
    offset += 1
    s_length = der_sig[offset]
    offset += 1
    s = der_sig[offset:offset + s_length]

    return r, s


def _construct_der_signature(r: bytes, s: bytes) -> bytes:
    """
    Construct DER-encoded signature from r and s components.
    """
    # DER: 0x30 [length] 0x02 [r_length] [r] 0x02 [s_length] [s]
    r_tlv = b'\x02' + bytes([len(r)]) + r
    s_tlv = b'\x02' + bytes([len(s)]) + s
    seq_content = r_tlv + s_tlv
    return b'\x30' + bytes([len(seq_content)]) + seq_content
