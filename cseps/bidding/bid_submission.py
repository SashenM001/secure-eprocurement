"""
CSePS Bid Submission

Orchestrates the complete bid submission workflow:
1. Encrypt bid
2. Sign encrypted bid
3. Create bid file
4. Append to ledger
"""

import os
import json
import time
from datetime import datetime
from typing import Dict, Tuple

from .bid_model import BidModel
from .bid_encryptor import BidEncryptor
from .bid_signer import BidSigner
from key_mgmt.key_storage import KeyStorage
from ledger.ledger_entry import LedgerEntry
from ledger.ledger_storage import LedgerStorage
from utils.crypto_utils import sha256_hex
from utils.exceptions import (
    InvalidBidError, EncryptionError, SignatureError,
    FileNotFoundError as CSePS_FileNotFoundError
)
from storage.file_manager import FileManager


class BidSubmission:
    """Orchestrates bid submission workflow."""

    @staticmethod
    def submit_bid(
        bidder_id: str,
        amount: float,
        deadline: int,
        data_dir: str,
        metadata: Dict = None
    ) -> Tuple[bool, str, Dict]:
        """
        Submit a bid: encrypt, sign, store, and ledger.

        Complete workflow:
        1. Create BidModel
        2. Load government public key
        3. Encrypt bid
        4. Load bidder private key
        5. Sign encrypted bid
        6. Create BID file
        7. Append to ledger

        Args:
            bidder_id: Bidder identifier
            amount: Bid amount
            deadline: Deadline as Unix timestamp
            data_dir: Data directory root
            metadata: Optional bid metadata

        Returns:
            Tuple of (success: bool, message: str, details: dict)

        Raises:
            InvalidBidError: If bid is invalid
            CSePS_FileNotFoundError: If required keys are missing
        """
        try:
            # Step 1: Create bid model
            bid = BidModel(
                bidder_id=bidder_id,
                amount=amount,
                deadline=deadline,
                metadata=metadata
            )

            # Step 2: Load government public key for encryption
            gov_public_key, gov_key_data = KeyStorage.load_government_public_key(data_dir)

            # Step 3: Encrypt bid
            encrypted_bid = BidEncryptor.encrypt_bid(bid, gov_public_key)

            # Step 4: Load bidder private key for signing
            bidder_private_key, bidder_key_data = KeyStorage.load_bidder_private_key(
                bidder_id, data_dir
            )
            bidder_public_key = bidder_private_key.public_key()

            # Step 5: Serialize encrypted bid for signing
            encrypted_bid_json = json.dumps(encrypted_bid, sort_keys=True, separators=(',', ':'))
            encrypted_bid_bytes = encrypted_bid_json.encode('utf-8')

            # Step 6: Sign encrypted bid
            signature = BidSigner.sign_encrypted_bid(encrypted_bid_bytes, bidder_private_key)

            # Step 7: Create BID file
            bid_id = BidSubmission._generate_bid_id()

            bid_file_data = {
                'bid_id': bid_id,
                'bidder_id': bidder_id,
                'bidder_pubkey': KeyStorage.load_bidder_public_key(bidder_id, data_dir)[1]['public_key'],
                'submission_timestamp': bid.submission_timestamp,
                'deadline': deadline,
                'encrypted_bid': encrypted_bid,
                'signature': signature,
                'signature_timestamp': int(time.time()),
                'bid_amount_encrypted_indicator': True
            }

            # Save BID file
            bid_dir = os.path.join(data_dir, 'bids')
            FileManager.ensure_directory(bid_dir)
            bid_file_path = os.path.join(bid_dir, f'{bid_id}.json')
            FileManager.write_json(bid_file_path, bid_file_data, indent=2)

            # Step 8: Compute hash of bid file for ledger
            bid_file_json = json.dumps(bid_file_data, sort_keys=True, separators=(',', ':'))
            bid_hash = sha256_hex(bid_file_json.encode('utf-8'))

            # Step 9: Append to ledger
            ledger_dir = os.path.join(data_dir, 'ledger')
            if not os.path.isdir(ledger_dir):
                LedgerStorage.initialize_ledger(data_dir)

            # Load current ledger to get next entry ID
            try:
                chain = LedgerStorage.load_ledger(data_dir)
                next_entry_id = len(chain.entries) + 1
                previous_hash = chain.get_tail_hash()
            except CSePS_FileNotFoundError:
                next_entry_id = 1
                previous_hash = '0' * 64

            # Create and append ledger entry
            entry = LedgerEntry(
                entry_id=next_entry_id,
                bid_id=bid_id,
                bidder_id=bidder_id,
                bid_hash=bid_hash,
                timestamp=int(time.time()),
                previous_hash=previous_hash
            )

            LedgerStorage.append_to_ledger(data_dir, entry)

            # Return success
            details = {
                'bid_id': bid_id,
                'bid_file': bid_file_path,
                'ledger_entry_id': entry.entry_id,
                'submission_timestamp': bid.submission_timestamp,
                'deadline': deadline,
                'deadline_human': datetime.fromtimestamp(deadline).isoformat() + 'Z'
            }

            return True, f"Bid {bid_id} submitted successfully", details

        except InvalidBidError as e:
            return False, f"Invalid bid: {str(e)}", {}
        except EncryptionError as e:
            return False, f"Encryption failed: {str(e)}", {}
        except SignatureError as e:
            return False, f"Signing failed: {str(e)}", {}
        except CSePS_FileNotFoundError as e:
            return False, f"Required key not found: {str(e)}", {}
        except Exception as e:
            return False, f"Bid submission failed: {str(e)}", {}

    @staticmethod
    def _generate_bid_id() -> str:
        """
        Generate unique bid ID.

        Format: BID_YYYYMMDD_HHMMSS_NNN (where NNN is a counter)

        Returns:
            Bid ID string
        """
        now = datetime.utcnow()
        timestamp = now.strftime('%Y%m%d_%H%M%S')

        # Add random component for uniqueness
        import random
        counter = random.randint(1, 999)

        return f'BID_{timestamp}_{counter:03d}'

    @staticmethod
    def list_submitted_bids(data_dir: str) -> list:
        """
        List all submitted bids (without decrypting).

        Args:
            data_dir: Data directory root

        Returns:
            List of bid summaries
        """
        bids = []
        bid_dir = os.path.join(data_dir, 'bids')

        if not os.path.isdir(bid_dir):
            return []

        for filename in os.listdir(bid_dir):
            if filename.endswith('.json'):
                file_path = os.path.join(bid_dir, filename)
                try:
                    bid_data = FileManager.read_json(file_path)
                    bids.append({
                        'bid_id': bid_data['bid_id'],
                        'bidder_id': bid_data['bidder_id'],
                        'submission_timestamp': bid_data['submission_timestamp'],
                        'deadline': bid_data['deadline'],
                        'status': 'pending'
                    })
                except Exception:
                    pass

        return sorted(bids, key=lambda x: x['submission_timestamp'])

    @staticmethod
    def load_bid_file(bid_id: str, data_dir: str) -> Dict:
        """
        Load a bid file (still encrypted).

        Args:
            bid_id: Bid ID
            data_dir: Data directory root

        Returns:
            Bid file data

        Raises:
            CSePS_FileNotFoundError: If bid not found
        """
        bid_path = os.path.join(data_dir, 'bids', f'{bid_id}.json')

        if not FileManager.file_exists(bid_path):
            raise CSePS_FileNotFoundError(f"Bid {bid_id} not found")

        return FileManager.read_json(bid_path)
