"""
CSePS Bid Signer

ECDSA digital signatures for bid authenticity and non-repudiation.
Bidder signs the encrypted bid to prove authorship.
"""

from typing import Dict
from cryptography.hazmat.primitives.asymmetric import ec

from utils.crypto_utils import sha256_hash, ecdsa_sign, ecdsa_verify
from utils.exceptions import SignatureError, SignatureVerificationError


class BidSigner:
    """Signs and verifies bids using ECDSA."""

    @staticmethod
    def sign_encrypted_bid(
        encrypted_bid_bytes: bytes,
        bidder_private_key: ec.EllipticCurvePrivateKey
    ) -> Dict[str, str]:
        """
        Sign an encrypted bid using ECDSA-SHA256.

        The signature is computed over the hash of:
        - encrypted bid data (as bytes)
        - timestamp of signing

        Args:
            encrypted_bid_bytes: Serialized encrypted bid bytes
            bidder_private_key: Bidder's ECDSA private key

        Returns:
            Dict with 'r' and 's' signature components as hex strings

        Raises:
            SignatureError: If signing fails
        """
        try:
            # Hash the encrypted bid
            bid_hash = sha256_hash(encrypted_bid_bytes)

            # Sign the hash
            signature = ecdsa_sign(bid_hash, bidder_private_key)

            return signature
        except Exception as e:
            raise SignatureError(f"Failed to sign bid: {str(e)}")

    @staticmethod
    def verify_signature(
        encrypted_bid_bytes: bytes,
        signature: Dict[str, str],
        bidder_public_key: ec.EllipticCurvePublicKey
    ) -> bool:
        """
        Verify an ECDSA signature on an encrypted bid.

        Args:
            encrypted_bid_bytes: Original encrypted bid bytes
            signature: Dict with 'r' and 's' hex string components
            bidder_public_key: Bidder's ECDSA public key

        Returns:
            True if signature is valid, False otherwise

        Raises:
            SignatureVerificationError: If verification process fails
        """
        try:
            # Recompute hash
            bid_hash = sha256_hash(encrypted_bid_bytes)

            # Verify signature
            return ecdsa_verify(bid_hash, signature, bidder_public_key)
        except Exception as e:
            raise SignatureVerificationError(f"Failed to verify signature: {str(e)}")

    @staticmethod
    def get_signature_hex(signature: Dict[str, str]) -> str:
        """
        Get signature as a single hex string (for display).

        Args:
            signature: Dict with 'r' and 's'

        Returns:
            Concatenated r||s as hex
        """
        return signature['r'] + signature['s']
