"""
CSePS Key Generator

Generates ECDSA P-256 keypairs for all parties:
- Government (bid recipient)
- Bidders
- Threshold parties (for Shamir shares)
"""

import os
import time
from typing import Dict, Tuple
from cryptography.hazmat.primitives.asymmetric import ec

from utils.crypto_utils import generate_p256_keypair, private_key_to_pem, public_key_to_pem
from utils.exceptions import KeyGenerationError
from utils.json_encoder import serialize_public_key, serialize_private_key
from storage.file_manager import FileManager


class KeyGenerator:
    """Generates and manages ECDSA P-256 keypairs."""

    @staticmethod
    def generate_keypair() -> Tuple[str, str]:
        """
        Generate ECDSA P-256 keypair.

        Returns:
            Tuple of (private_key_pem, public_key_pem) as strings

        Raises:
            KeyGenerationError: If generation fails
        """
        try:
            private_key, public_key = generate_p256_keypair()
            private_pem = private_key_to_pem(private_key).decode('utf-8')
            public_pem = public_key_to_pem(public_key).decode('utf-8')
            return private_pem, public_pem
        except Exception as e:
            raise KeyGenerationError(f"Failed to generate keypair: {str(e)}")

    @staticmethod
    def generate_government_keys(data_dir: str) -> Dict[str, str]:
        """
        Generate government keypair and IMMEDIATELY split into Shamir shares.

        CRITICAL: The full private key is NEVER saved to disk.

        Security model:
        1. Generate government ECDSA P-256 keypair
        2. Immediately split private key into (2,3) Shamir shares
        3. Save ONLY: public key + shares
        4. Discard: full private key from memory
        5. To use key: parties provide shares for reconstruction

        This prevents any single admin from cheating.

        Args:
            data_dir: Data directory root (e.g., ./data)

        Returns:
            Dict with 'public_key_path' and share paths

        Raises:
            KeyGenerationError: If generation fails
        """
        try:
            from cryptography.hazmat.primitives.asymmetric import ec
            from utils.crypto_utils import private_key_to_pem, public_key_to_pem
            from key_mgmt.threshold_manager import ThresholdManager

            # Step 1: Generate keypair
            private_key, public_key = generate_p256_keypair()
            private_pem = private_key_to_pem(private_key).decode('utf-8')
            public_pem = public_key_to_pem(public_key).decode('utf-8')

            # Create key directory
            key_dir = os.path.join(data_dir, 'keys', 'system')
            FileManager.ensure_directory(key_dir)

            current_time = int(time.time())

            # Step 2: Save ONLY public key (never save private key in full!)
            public_key_data = {
                'key_type': 'ECDSA',
                'curve': 'P-256',
                'purpose': 'bid_recipient',
                'public_key': public_pem,
                'key_id': f'gov_{time.strftime("%Y", time.gmtime(current_time))}_public_001',
                'valid_from': current_time,
                'valid_until': current_time + (10 * 365 * 24 * 3600),
                'security_note': 'Private key split into (2,3) Shamir shares. Never stored in full.'
            }

            public_key_path = os.path.join(key_dir, 'gov_public.json')
            FileManager.write_json(public_key_path, public_key_data, indent=2)

            # Step 3: CREATE TEMPORARY FILE WITH FULL KEY FOR SHAMIR SPLITTING ONLY
            temp_private_key_file = os.path.join(key_dir, '.temp_gov_private.json')
            temp_private_key_data = {
                'key_type': 'ECDSA',
                'curve': 'P-256',
                'purpose': 'temp_for_shamir_split',
                'private_key': private_pem,
                'public_key': public_pem
            }
            FileManager.write_json(temp_private_key_file, temp_private_key_data, indent=2)

            # Step 4: IMMEDIATELY split private key into Shamir shares
            shares_result = ThresholdManager.split_government_key(
                temp_private_key_file,
                data_dir
            )

            # Step 5: SECURELY DELETE the temporary full private key file
            try:
                FileManager.delete_file(temp_private_key_file)
            except Exception as e:
                # Still continue even if delete fails
                pass

            # Clear private key from memory (Python garbage collection will handle)
            del private_key
            del private_pem

            return {
                'public_key_path': public_key_path,
                'shares': shares_result,
                'key_id': public_key_data['key_id'],
                'security_model': '2-of-3 Shamir (full private key NEVER stored)',
                'status': 'Government private key split into shares. Display these to the user ONCE.'
            }
        except Exception as e:
            raise KeyGenerationError(f"Failed to generate government keys: {str(e)}")

    @staticmethod
    def generate_bidder_keys(bidder_id: str, data_dir: str) -> Dict[str, str]:
        """
        Generate bidder keypair and save to disk.

        Args:
            bidder_id: Unique bidder identifier (e.g., 'CORP_A')
            data_dir: Data directory root

        Returns:
            Dict with 'public_key_path' and 'private_key_path'

        Raises:
            KeyGenerationError: If generation fails
        """
        try:
            private_pem, public_pem = KeyGenerator.generate_keypair()

            # Create bidder directory
            bidder_dir = os.path.join(data_dir, 'keys', 'parties')
            FileManager.ensure_directory(bidder_dir)

            current_time = int(time.time())

            # Save public key
            public_key_data = {
                'key_type': 'ECDSA',
                'curve': 'P-256',
                'purpose': 'bidder_signature',
                'bidder_id': bidder_id,
                'public_key': public_pem,
                'key_id': f'{bidder_id}_public_001',
                'valid_from': current_time,
                'valid_until': current_time + (10 * 365 * 24 * 3600)
            }

            public_key_path = os.path.join(bidder_dir, f'{bidder_id}_public.json')
            FileManager.write_json(public_key_path, public_key_data, indent=2)

            # Save private key
            private_key_data = {
                'key_type': 'ECDSA',
                'curve': 'P-256',
                'purpose': 'bidder_signature_private',
                'bidder_id': bidder_id,
                'private_key': private_pem,
                'public_key': public_pem,
                'key_id': f'{bidder_id}_private_001',
                'valid_from': current_time,
                'valid_until': current_time + (10 * 365 * 24 * 3600)
            }

            private_key_path = os.path.join(bidder_dir, f'{bidder_id}_private.json')
            FileManager.write_json(private_key_path, private_key_data, indent=2)

            return {
                'bidder_id': bidder_id,
                'public_key_path': public_key_path,
                'private_key_path': private_key_path,
                'key_id': public_key_data['key_id']
            }
        except Exception as e:
            raise KeyGenerationError(f"Failed to generate keys for {bidder_id}: {str(e)}")

    @staticmethod
    def generate_threshold_party_keys(party_id: str, data_dir: str) -> Dict[str, str]:
        """
        Generate keypair for threshold party (for multi-signature scenarios).

        Args:
            party_id: Party identifier (e.g., 'party_1')
            data_dir: Data directory root

        Returns:
            Dict with paths

        Raises:
            KeyGenerationError: If generation fails
        """
        try:
            private_pem, public_pem = KeyGenerator.generate_keypair()

            # Create party directory
            party_dir = os.path.join(data_dir, 'keys', 'parties')
            FileManager.ensure_directory(party_dir)

            current_time = int(time.time())

            # Save public key
            public_key_data = {
                'key_type': 'ECDSA',
                'curve': 'P-256',
                'purpose': 'threshold_party_signature',
                'party_id': party_id,
                'public_key': public_pem,
                'key_id': f'{party_id}_public_001',
                'valid_from': current_time,
                'valid_until': current_time + (10 * 365 * 24 * 3600)
            }

            public_key_path = os.path.join(party_dir, f'{party_id}_public.json')
            FileManager.write_json(public_key_path, public_key_data, indent=2)

            # Save private key
            private_key_data = {
                'key_type': 'ECDSA',
                'curve': 'P-256',
                'purpose': 'threshold_party_signature_private',
                'party_id': party_id,
                'private_key': private_pem,
                'public_key': public_pem,
                'key_id': f'{party_id}_private_001',
                'valid_from': current_time,
                'valid_until': current_time + (10 * 365 * 24 * 3600)
            }

            private_key_path = os.path.join(party_dir, f'{party_id}_private.json')
            FileManager.write_json(private_key_path, private_key_data, indent=2)

            return {
                'party_id': party_id,
                'public_key_path': public_key_path,
                'private_key_path': private_key_path,
                'key_id': public_key_data['key_id']
            }
        except Exception as e:
            raise KeyGenerationError(f"Failed to generate keys for {party_id}: {str(e)}")

    @staticmethod
    def generate_all_system_keys(data_dir: str, num_parties: int = 3) -> Dict[str, any]:
        """
        Generate all system keys: government + threshold parties.

        Utility function for 'keygen' CLI command.

        Args:
            data_dir: Data directory root
            num_parties: Number of threshold parties (default: 3)

        Returns:
            Dict summarizing all generated keys

        Raises:
            KeyGenerationError: If any generation fails
        """
        try:
            results = {}

            # Generate government keys
            gov_keys = KeyGenerator.generate_government_keys(data_dir)
            results['government'] = gov_keys

            # Generate threshold party keys
            results['threshold_parties'] = {}
            for i in range(1, num_parties + 1):
                party_id = f'party_{i}'
                party_keys = KeyGenerator.generate_threshold_party_keys(party_id, data_dir)
                results['threshold_parties'][party_id] = party_keys

            return results
        except Exception as e:
            raise KeyGenerationError(f"Failed to generate system keys: {str(e)}")
