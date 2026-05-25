"""
CSePS Ledger Storage

Persist and load the hash chain ledger to/from JSON files.
"""

import os
from typing import Tuple

from .hash_chain import HashChain
from .ledger_entry import LedgerEntry
from utils.crypto_utils import sha256_hex
from utils.exceptions import FileNotFoundError, LedgerCorruptedError
from storage.file_manager import FileManager


class LedgerStorage:
    """Manages ledger persistence."""

    @staticmethod
    def initialize_ledger(data_dir: str) -> str:
        """
        Initialize empty ledger file.

        Creates an empty JSON array at ledger.json path.

        Args:
            data_dir: Data directory root

        Returns:
            Path to ledger file
        """
        ledger_dir = os.path.join(data_dir, 'ledger')
        FileManager.ensure_directory(ledger_dir)

        ledger_path = os.path.join(ledger_dir, 'ledger.json')

        # Write empty array
        FileManager.write_json(ledger_path, [], indent=2)

        return ledger_path

    @staticmethod
    def load_ledger(data_dir: str) -> HashChain:
        """
        Load ledger from storage.

        Args:
            data_dir: Data directory root

        Returns:
            HashChain instance loaded from disk

        Raises:
            FileNotFoundError: If ledger file doesn't exist
            LedgerCorruptedError: If ledger is corrupted
        """
        ledger_path = os.path.join(data_dir, 'ledger', 'ledger.json')

        if not FileManager.file_exists(ledger_path):
            raise FileNotFoundError(f"Ledger file not found at {ledger_path}")

        try:
            data = FileManager.read_json(ledger_path)

            if not isinstance(data, list):
                raise LedgerCorruptedError("Ledger is not a JSON array")

            # Load as HashChain (validates integrity)
            chain = HashChain.from_list(data)
            return chain
        except LedgerCorruptedError:
            raise
        except Exception as e:
            raise LedgerCorruptedError(f"Failed to load ledger: {str(e)}")

    @staticmethod
    def append_to_ledger(
        data_dir: str,
        entry: LedgerEntry
    ) -> Tuple[bool, str]:
        """
        Append entry to ledger atomically.

        Uses FileManager's atomic write pattern.

        Args:
            data_dir: Data directory root
            entry: Entry to append

        Returns:
            Tuple of (success: bool, message: str)

        Raises:
            FileNotFoundError: If ledger doesn't exist
            LedgerCorruptedError: If ledger is corrupted
        """
        try:
            ledger_path = os.path.join(data_dir, 'ledger', 'ledger.json')

            if not FileManager.file_exists(ledger_path):
                # Initialize if doesn't exist
                FileManager.ensure_directory(os.path.dirname(ledger_path))
                FileManager.write_json(ledger_path, [], indent=2)

            # Load current ledger
            current_data = FileManager.read_json(ledger_path)

            if not isinstance(current_data, list):
                raise LedgerCorruptedError("Ledger is not a JSON array")

            # Validate integrity of existing chain
            try:
                chain = HashChain.from_list(current_data)
            except Exception as e:
                raise LedgerCorruptedError(f"Current ledger is corrupted: {str(e)}")

            # Append entry to chain
            chain.append_entry(entry)

            # Write back to storage (atomic)
            entry_data = entry.to_dict()
            FileManager.append_json_array(ledger_path, entry_data)

            return True, f"Entry {entry.entry_id} (bid {entry.bid_id}) appended to ledger"
        except (FileNotFoundError, LedgerCorruptedError):
            raise
        except Exception as e:
            raise LedgerCorruptedError(f"Failed to append to ledger: {str(e)}")

    @staticmethod
    def export_ledger_csv(data_dir: str, output_path: str) -> str:
        """
        Export ledger as CSV for audit/publication.

        Args:
            data_dir: Data directory root
            output_path: Output CSV file path

        Returns:
            Path to exported CSV file
        """
        try:
            chain = LedgerStorage.load_ledger(data_dir)

            headers = ['entry_id', 'timestamp', 'bid_id', 'bidder_id', 'bid_hash', 'entry_hash']
            rows = []

            for entry in chain.entries:
                rows.append([
                    entry.entry_id,
                    entry.timestamp,
                    entry.bid_id,
                    entry.bidder_id,
                    entry.bid_hash,
                    entry.entry_hash
                ])

            FileManager.write_csv(output_path, headers, rows)
            return output_path
        except Exception as e:
            raise LedgerCorruptedError(f"Failed to export ledger: {str(e)}")

    @staticmethod
    def get_ledger_stats(data_dir: str) -> dict:
        """
        Get statistics about the ledger.

        Args:
            data_dir: Data directory root

        Returns:
            Dict with statistics
        """
        try:
            chain = LedgerStorage.load_ledger(data_dir)

            if len(chain.entries) == 0:
                return {
                    'total_entries': 0,
                    'total_bids': 0,
                    'unique_bidders': 0,
                    'date_range': None,
                    'integrity_status': 'valid'
                }

            # Count unique bidders
            bidder_ids = set(entry.bidder_id for entry in chain.entries)

            # Get date range
            min_timestamp = min(entry.timestamp for entry in chain.entries)
            max_timestamp = max(entry.timestamp for entry in chain.entries)

            # Verify integrity
            is_valid, _ = chain.validate_chain()

            return {
                'total_entries': len(chain.entries),
                'total_bids': len(chain.entries),
                'unique_bidders': len(bidder_ids),
                'bidders': sorted(list(bidder_ids)),
                'first_entry_timestamp': min_timestamp,
                'last_entry_timestamp': max_timestamp,
                'chain_root': chain.get_chain_root(),
                'integrity_status': 'valid' if is_valid else 'corrupted'
            }
        except FileNotFoundError:
            return {'total_entries': 0, 'integrity_status': 'no_ledger'}
        except Exception as e:
            return {'integrity_status': 'error', 'error': str(e)}
