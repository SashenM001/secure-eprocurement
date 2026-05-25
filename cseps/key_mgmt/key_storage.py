"""
CSePS Key Storage

Load and manage cryptographic keys from persistent storage.
"""

import os
from typing import Dict, Optional, Tuple
from cryptography.hazmat.primitives.asymmetric import ec

from utils.crypto_utils import pem_to_private_key, pem_to_public_key
from utils.exceptions import FileNotFoundError, InvalidKeyError
from storage.file_manager import FileManager


class KeyStorage:
    """Loads and manages keys from persistent storage."""

    @staticmethod
    def load_government_public_key(data_dir: str) -> Tuple[ec.EllipticCurvePublicKey, Dict]:
        """
        Load government public key from storage.

        Args:
            data_dir: Data directory root

        Returns:
            Tuple of (public_key_object, key_metadata_dict)

        Raises:
            FileNotFoundError: If key file doesn't exist
            InvalidKeyError: If key is corrupted
        """
        try:
            key_path = os.path.join(data_dir, 'keys', 'system', 'gov_public.json')

            if not FileManager.file_exists(key_path):
                raise FileNotFoundError(f"Government public key not found at {key_path}")

            key_data = FileManager.read_json(key_path)

            # Validate structure
            if 'public_key' not in key_data:
                raise InvalidKeyError("Public key not found in key data")

            # Load PEM
            public_key = pem_to_public_key(key_data['public_key'].encode('utf-8'))

            return public_key, key_data
        except (FileNotFoundError, InvalidKeyError):
            raise
        except Exception as e:
            raise InvalidKeyError(f"Failed to load government public key: {str(e)}")

    @staticmethod
    def load_government_private_key(data_dir: str) -> Tuple[ec.EllipticCurvePrivateKey, Dict]:
        """
        ❌ DEPRECATED: Government private key is NEVER stored in full.

        Security Design:
        The government's private key was split into (2,3) Shamir shares
        immediately upon generation. The full key NEVER exists on disk.

        To decrypt bids:
        1. Threshold parties provide their Shamir shares
        2. System reconstructs the key from at least 2 shares
        3. Key exists only in memory, never saved
        4. No single admin can access the full key alone

        Args:
            data_dir: Data directory root

        Raises:
            InvalidKeyError: Always (deliberate security design)
        """
        raise InvalidKeyError(
            "❌ Government private key is NOT stored in full (security by design). "
            "\n\nTo decrypt bids, use ThresholdManager.reconstruct_secret() "
            "with shares from at least 2 threshold parties. "
            "\n\nNo single admin alone can decrypt bids. "
            "This prevents insider attacks and ensures distributed authority."
        )

    @staticmethod
    def load_bidder_public_key(bidder_id: str, data_dir: str) -> Tuple[ec.EllipticCurvePublicKey, Dict]:
        """
        Load bidder's public key from storage.

        Args:
            bidder_id: Bidder identifier
            data_dir: Data directory root

        Returns:
            Tuple of (public_key_object, key_metadata_dict)

        Raises:
            FileNotFoundError: If key file doesn't exist
            InvalidKeyError: If key is corrupted
        """
        try:
            key_path = os.path.join(data_dir, 'keys', 'parties', f'{bidder_id}_public.json')

            if not FileManager.file_exists(key_path):
                raise FileNotFoundError(f"Public key not found for bidder {bidder_id}")

            key_data = FileManager.read_json(key_path)

            if 'public_key' not in key_data:
                raise InvalidKeyError("Public key not found in key data")

            public_key = pem_to_public_key(key_data['public_key'].encode('utf-8'))

            return public_key, key_data
        except (FileNotFoundError, InvalidKeyError):
            raise
        except Exception as e:
            raise InvalidKeyError(f"Failed to load public key for {bidder_id}: {str(e)}")

    @staticmethod
    def load_bidder_private_key(bidder_id: str, data_dir: str) -> Tuple[ec.EllipticCurvePrivateKey, Dict]:
        """
        Load bidder's private key from storage (for signing).

        Args:
            bidder_id: Bidder identifier
            data_dir: Data directory root

        Returns:
            Tuple of (private_key_object, key_metadata_dict)

        Raises:
            FileNotFoundError: If key file doesn't exist
            InvalidKeyError: If key is corrupted
        """
        try:
            key_path = os.path.join(data_dir, 'keys', 'parties', f'{bidder_id}_private.json')

            if not FileManager.file_exists(key_path):
                raise FileNotFoundError(f"Private key not found for bidder {bidder_id}")

            key_data = FileManager.read_json(key_path)

            if 'private_key' not in key_data:
                raise InvalidKeyError("Private key not found in key data")

            private_key = pem_to_private_key(key_data['private_key'].encode('utf-8'))

            return private_key, key_data
        except (FileNotFoundError, InvalidKeyError):
            raise
        except Exception as e:
            raise InvalidKeyError(f"Failed to load private key for {bidder_id}: {str(e)}")

    @staticmethod
    def load_party_public_key(party_id: str, data_dir: str) -> Tuple[ec.EllipticCurvePublicKey, Dict]:
        """
        Load threshold party's public key.

        Args:
            party_id: Party identifier (e.g., 'party_1')
            data_dir: Data directory root

        Returns:
            Tuple of (public_key_object, key_metadata_dict)

        Raises:
            FileNotFoundError: If key file doesn't exist
            InvalidKeyError: If key is corrupted
        """
        try:
            key_path = os.path.join(data_dir, 'keys', 'parties', f'{party_id}_public.json')

            if not FileManager.file_exists(key_path):
                raise FileNotFoundError(f"Public key not found for party {party_id}")

            key_data = FileManager.read_json(key_path)

            if 'public_key' not in key_data:
                raise InvalidKeyError("Public key not found in key data")

            public_key = pem_to_public_key(key_data['public_key'].encode('utf-8'))

            return public_key, key_data
        except (FileNotFoundError, InvalidKeyError):
            raise
        except Exception as e:
            raise InvalidKeyError(f"Failed to load public key for {party_id}: {str(e)}")

    @staticmethod
    def load_party_private_key(party_id: str, data_dir: str) -> Tuple[ec.EllipticCurvePrivateKey, Dict]:
        """
        Load threshold party's private key.

        Args:
            party_id: Party identifier
            data_dir: Data directory root

        Returns:
            Tuple of (private_key_object, key_metadata_dict)

        Raises:
            FileNotFoundError: If key file doesn't exist
            InvalidKeyError: If key is corrupted
        """
        try:
            key_path = os.path.join(data_dir, 'keys', 'parties', f'{party_id}_private.json')

            if not FileManager.file_exists(key_path):
                raise FileNotFoundError(f"Private key not found for party {party_id}")

            key_data = FileManager.read_json(key_path)

            if 'private_key' not in key_data:
                raise InvalidKeyError("Private key not found in key data")

            private_key = pem_to_private_key(key_data['private_key'].encode('utf-8'))

            return private_key, key_data
        except (FileNotFoundError, InvalidKeyError):
            raise
        except Exception as e:
            raise InvalidKeyError(f"Failed to load private key for {party_id}: {str(e)}")

    @staticmethod
    def list_bidder_public_keys(data_dir: str) -> Dict[str, str]:
        """
        List all available bidder public key files.

        Returns:
            Dict mapping bidder_id to key file path
        """
        party_dir = os.path.join(data_dir, 'keys', 'parties')
        if not os.path.isdir(party_dir):
            return {}

        bidder_keys = {}
        for file in os.listdir(party_dir):
            if file.endswith('_public.json') and not file.startswith('party_'):
                bidder_id = file.replace('_public.json', '')
                bidder_keys[bidder_id] = os.path.join(party_dir, file)

        return bidder_keys
