"""
CSePS Signature Verifier

Verify ECDSA signatures on bids for authenticity and non-repudiation.
"""

import json
from typing import Dict, Tuple
from cryptography.hazmat.primitives.asymmetric import ec

from bidding.bid_signer import BidSigner
from key_mgmt.key_storage import KeyStorage
from utils.exceptions import SignatureVerificationError, FileNotFoundError as CSePS_FileNotFoundError


class SignatureVerifier:
    """Verifies digital signatures on bids."""

    @staticmethod
    def verify_bid_signature(
        bid_file_data: Dict,
        data_dir: str
    ) -> Tuple[bool, str]:
        """
        Verify ECDSA signature on a bid file.

        Args:
            bid_file_data: Loaded bid file dict
            data_dir: Data directory root

        Returns:
            Tuple of (is_valid: bool, message: str)

        Raises:
            SignatureVerificationError: If verification fails
        """
        try:
            bid_id = bid_file_data['bid_id']
            bidder_id = bid_file_data['bidder_id']
            signature = bid_file_data['signature']
            encrypted_bid = bid_file_data['encrypted_bid']

            # Reconstruct the exact bytes that were signed
            # (encrypted bid as JSON)
            encrypted_bid_json = json.dumps(encrypted_bid, sort_keys=True, separators=(',', ':'))
            encrypted_bid_bytes = encrypted_bid_json.encode('utf-8')

            # Load bidder public key
            bidder_public_key, _ = KeyStorage.load_bidder_public_key(bidder_id, data_dir)

            # Verify signature
            is_valid = BidSigner.verify_signature(
                encrypted_bid_bytes,
                signature,
                bidder_public_key
            )

            if is_valid:
                return True, f"Signature valid for bid {bid_id} (bidder: {bidder_id})"
            else:
                return False, f"Signature invalid for bid {bid_id}: signature verification failed"

        except CSePS_FileNotFoundError as e:
            raise SignatureVerificationError(f"Bidder key not found: {str(e)}")
        except KeyError as e:
            raise SignatureVerificationError(f"Missing field in bid file: {str(e)}")
        except Exception as e:
            raise SignatureVerificationError(f"Signature verification failed: {str(e)}")

    @staticmethod
    def verify_all_bids(data_dir: str) -> Dict:
        """
        Verify signatures on all submitted bids.

        Args:
            data_dir: Data directory root

        Returns:
            Dict with verification results
        """
        import os
        from storage.file_manager import FileManager

        results = {
            'total': 0,
            'valid': 0,
            'invalid': 0,
            'errors': 0,
            'details': []
        }

        bid_dir = os.path.join(data_dir, 'bids')

        if not os.path.isdir(bid_dir):
            return results

        for filename in os.listdir(bid_dir):
            if filename.endswith('.json'):
                results['total'] += 1
                bid_path = os.path.join(bid_dir, filename)

                try:
                    bid_file_data = FileManager.read_json(bid_path)
                    is_valid, message = SignatureVerifier.verify_bid_signature(
                        bid_file_data, data_dir
                    )

                    if is_valid:
                        results['valid'] += 1
                        status = 'VALID'
                    else:
                        results['invalid'] += 1
                        status = 'INVALID'

                    results['details'].append({
                        'bid_id': bid_file_data['bid_id'],
                        'bidder_id': bid_file_data['bidder_id'],
                        'status': status,
                        'message': message
                    })

                except Exception as e:
                    results['errors'] += 1
                    results['details'].append({
                        'bid_id': filename,
                        'status': 'ERROR',
                        'message': str(e)
                    })

        return results

    @staticmethod
    def extract_signer_info(bid_file_data: Dict) -> Dict:
        """
        Extract information about who signed the bid.

        Args:
            bid_file_data: Bid file dict

        Returns:
            Dict with signer info (bidder_id, timestamp, etc.)
        """
        return {
            'bidder_id': bid_file_data['bidder_id'],
            'signature_timestamp': bid_file_data['signature_timestamp'],
            'signature': bid_file_data['signature'],
            'bid_id': bid_file_data['bid_id']
        }
