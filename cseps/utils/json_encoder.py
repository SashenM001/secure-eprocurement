"""
CSePS JSON Encoder

Custom JSON serialization for cryptographic objects:
- ECC keys
- Signatures
- Encrypted data
"""

import json
from typing import Any, Dict
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

from .crypto_utils import private_key_to_pem, public_key_to_pem
from .exceptions import ValidationError


class CSePS_JSONEncoder(json.JSONEncoder):
    """Custom JSON encoder for CSePS objects."""

    def default(self, obj: Any) -> Any:
        """Handle custom object encoding."""
        if isinstance(obj, ec.EllipticCurvePrivateKey):
            return private_key_to_pem(obj).decode('utf-8')
        elif isinstance(obj, ec.EllipticCurvePublicKey):
            return public_key_to_pem(obj).decode('utf-8')
        return super().default(obj)


def serialize_public_key(public_key: ec.EllipticCurvePublicKey) -> str:
    """
    Serialize a public key to PEM string.

    Args:
        public_key: ECC public key

    Returns:
        PEM-formatted string
    """
    return public_key_to_pem(public_key).decode('utf-8')


def serialize_private_key(private_key: ec.EllipticCurvePrivateKey) -> str:
    """
    Serialize a private key to PEM string.

    Args:
        private_key: ECC private key

    Returns:
        PEM-formatted string
    """
    return private_key_to_pem(private_key).decode('utf-8')


def serialize_signature(signature: Dict[str, str]) -> Dict[str, str]:
    """
    Serialize signature dict (already in hex format).

    Args:
        signature: Dict with 'r' and 's' hex strings

    Returns:
        Same signature dict
    """
    if not isinstance(signature, dict) or 'r' not in signature or 's' not in signature:
        raise ValidationError("Invalid signature format")
    return signature


def serialize_encrypted_bid(encrypted: Dict[str, str]) -> Dict[str, str]:
    """
    Serialize encrypted bid data.

    Args:
        encrypted: Dict with 'ephemeral_pubkey', 'ciphertext', 'tag'

    Returns:
        Same encrypted dict
    """
    required_fields = {'ephemeral_pubkey', 'ciphertext', 'tag'}
    if not isinstance(encrypted, dict) or not required_fields.issubset(encrypted.keys()):
        raise ValidationError("Invalid encrypted bid format")
    return encrypted


def to_json(obj: Any, indent: int = None, **kwargs) -> str:
    """
    Serialize object to JSON string using CSePS encoder.

    Args:
        obj: Object to serialize
        indent: JSON indentation level

    Returns:
        JSON string
    """
    return json.dumps(obj, cls=CSePS_JSONEncoder, indent=indent, **kwargs)


def from_json(json_str: str) -> Any:
    """
    Deserialize JSON string.

    Args:
        json_str: JSON string

    Returns:
        Deserialized Python object
    """
    return json.loads(json_str)
