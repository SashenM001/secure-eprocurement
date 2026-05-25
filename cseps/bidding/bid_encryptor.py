"""
CSePS Bid Encryptor

ECIES encryption for bid data.
Ensures bids remain confidential until deadline.
"""

from typing import Dict
from cryptography.hazmat.primitives.asymmetric import ec

from .bid_model import BidModel
from utils.crypto_utils import ecies_encrypt, ecies_decrypt
from utils.exceptions import EncryptionError, DecryptionError


class BidEncryptor:
    """Encrypts and decrypts bid data using ECIES."""

    @staticmethod
    def encrypt_bid(bid: BidModel, recipient_public_key: ec.EllipticCurvePublicKey) -> Dict[str, str]:
        """
        Encrypt a bid using ECIES.

        Args:
            bid: BidModel instance
            recipient_public_key: Government's ECC public key

        Returns:
            Dict with 'ephemeral_pubkey', 'ciphertext', 'tag'

        Raises:
            EncryptionError: If encryption fails
        """
        try:
            bid_json_bytes = bid.to_json_bytes()
            encrypted = ecies_encrypt(bid_json_bytes, recipient_public_key)
            return encrypted
        except Exception as e:
            raise EncryptionError(f"Failed to encrypt bid: {str(e)}")

    @staticmethod
    def decrypt_bid(
        encrypted_dict: Dict[str, str],
        recipient_private_key: ec.EllipticCurvePrivateKey
    ) -> BidModel:
        """
        Decrypt a bid using ECIES.

        Args:
            encrypted_dict: Dict with 'ephemeral_pubkey', 'ciphertext', 'tag'
            recipient_private_key: Government's ECC private key

        Returns:
            Decrypted BidModel instance

        Raises:
            DecryptionError: If decryption fails
        """
        try:
            plaintext_bytes = ecies_decrypt(encrypted_dict, recipient_private_key)
            plaintext_json = plaintext_bytes.decode('utf-8')

            import json
            bid_dict = json.loads(plaintext_json)

            bid = BidModel.from_dict(bid_dict)
            return bid
        except Exception as e:
            raise DecryptionError(f"Failed to decrypt bid: {str(e)}")
