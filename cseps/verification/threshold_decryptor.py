"""
CSePS Threshold Decryptor

Reconstruct decryption key from Shamir shares and decrypt bids.
Implements (2,3) threshold scheme: any 2 of 3 parties can decrypt.
"""

import time
from typing import List, Dict, Tuple
from cryptography.hazmat.primitives.asymmetric import ec

from bidding.bid_encryptor import BidEncryptor
from bidding.bid_model import BidModel
from key_mgmt.threshold_manager import ThresholdManager
from key_mgmt.key_storage import KeyStorage
from utils.crypto_utils import (
    shamir_reconstruct_secret, pem_to_private_key, sha256_hash, sha256_hex
)
from utils.exceptions import (
    DecryptionError, InsufficientSharesError, KeyReconstructionError,
    InvalidKeyError
)


class ThresholdDecryptor:
    """Decrypts bids using Shamir (2,3) threshold scheme."""

    @staticmethod
    def decrypt_bid_with_threshold(
        encrypted_bid_dict: Dict,
        raw_shares: List[Dict],
        data_dir: str
    ) -> Tuple[BidModel, Dict]:
        """
        Decrypt a bid using manually provided threshold shares.

        Process:
        1. Pass raw shares to reconstruction method
        2. Reconstruct government decryption key
        3. Decrypt bid using reconstructed key
        4. Validate decrypted bid

        Args:
            encrypted_bid_dict: Encrypted bid dict ('ephemeral_pubkey', 'ciphertext', 'tag')
            raw_shares: List of raw share dictionaries
            data_dir: Data directory root (unused now for shares)

        Returns:
            Tuple of (decrypted_bid, metadata)

        Raises:
            InsufficientSharesError: If insufficient shares provided
            KeyReconstructionError: If key reconstruction fails
            DecryptionError: If decryption fails
        """
        try:
            # Step 1 & 2: Reconstruct private key directly from raw shares
            from key_mgmt.threshold_manager import ThresholdManager
            government_private_key = ThresholdManager.reconstruct_government_key_from_shares(raw_shares)

            # Step 3: Decrypt using reconstructed government key
            decrypted_bid = BidEncryptor.decrypt_bid(
                encrypted_bid_dict,
                government_private_key
            )

            # Step 4: Validate decrypted bid
            if not isinstance(decrypted_bid, BidModel):
                raise DecryptionError("Decryption did not produce valid BidModel")

            metadata = {
                'decryption_shares_count': len(raw_shares),
                'decryption_timestamp': int(time.time()),
                'threshold_scheme': f"{ThresholdManager.THRESHOLD}-of-{ThresholdManager.TOTAL_SHARES}",
                'decryption_method': 'Shamir + ECIES'
            }

            return decrypted_bid, metadata

        except (InsufficientSharesError, KeyReconstructionError, DecryptionError):
            raise
        except Exception as e:
            raise DecryptionError(f"Threshold decryption failed: {str(e)}")

    @staticmethod
    def verify_shares_available(data_dir: str) -> Dict[str, bool]:
        """
        Check which threshold parties' shares are available.

        Args:
            data_dir: Data directory root

        Returns:
            Dict mapping party_id to availability (True/False)
        """
        return ThresholdManager.verify_shares(data_dir)

    @staticmethod
    def get_available_parties(data_dir: str) -> List[str]:
        """
        Get list of parties that have available shares.

        Args:
            data_dir: Data directory root

        Returns:
            List of party IDs that have shares
        """
        share_status = ThresholdManager.verify_shares(data_dir)
        return [party_id for party_id, available in share_status.items() if available]

    @staticmethod
    def can_decrypt(data_dir: str) -> Tuple[bool, str]:
        """
        Check if enough shares are available for decryption.

        Args:
            data_dir: Data directory root

        Returns:
            Tuple of (can_decrypt: bool, message: str)
        """
        available_parties = ThresholdDecryptor.get_available_parties(data_dir)

        if len(available_parties) >= ThresholdManager.THRESHOLD:
            return True, f"Can decrypt: {len(available_parties)} parties available (need {ThresholdManager.THRESHOLD})"
        else:
            return False, f"Cannot decrypt: only {len(available_parties)} parties available (need {ThresholdManager.THRESHOLD})"


