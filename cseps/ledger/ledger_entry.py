"""
CSePS Ledger Entry

Single entry in the append-only hash chain ledger.
Represents a submitted bid in the procurment system.
"""

import time
from typing import Dict, Any, Optional
import json

from utils.crypto_utils import sha256_hex, sha256_hash
from utils.exceptions import ValidationError


class LedgerEntry:
    """Represents a single entry in the hash chain ledger."""

    def __init__(
        self,
        entry_id: int,
        bid_id: str,
        bidder_id: str,
        bid_hash: str,
        timestamp: Optional[int] = None,
        previous_hash: Optional[str] = None
    ):
        """
        Initialize a ledger entry.

        Args:
            entry_id: Sequential entry number
            bid_id: Unique bid identifier (e.g., 'BID_20260304_001')
            bidder_id: Identifier of bidding entity
            bid_hash: SHA-256 hash of the bid file
            timestamp: Unix timestamp (defaults to current time)
            previous_hash: SHA-256 hash of previous entry (defaults to all zeros for first entry)

        Raises:
            ValidationError: If any field is invalid
        """
        self.entry_id = entry_id
        self.bid_id = bid_id
        self.bidder_id = bidder_id
        self.bid_hash = bid_hash
        self.timestamp = timestamp if timestamp is not None else int(time.time())
        self.previous_hash = previous_hash if previous_hash is not None else '0' * 64

        self._validate()

        # Compute entry hash (hash of this entry's data, linking to previous)
        self.entry_hash = self._compute_hash()

    def _validate(self) -> None:
        """Validate entry fields."""
        if not isinstance(self.entry_id, int) or self.entry_id < 1:
            raise ValidationError(f"Invalid entry_id: {self.entry_id}")

        if not isinstance(self.bid_id, str) or len(self.bid_id.strip()) == 0:
            raise ValidationError(f"Invalid bid_id: {self.bid_id}")

        if not isinstance(self.bidder_id, str) or len(self.bidder_id.strip()) == 0:
            raise ValidationError(f"Invalid bidder_id: {self.bidder_id}")

        if not isinstance(self.bid_hash, str) or len(self.bid_hash) != 64:
            raise ValidationError(f"Invalid bid_hash format: {self.bid_hash}")

        # Validate hex characters
        try:
            int(self.bid_hash, 16)
        except ValueError:
            raise ValidationError(f"bid_hash is not valid hex: {self.bid_hash}")

        if not isinstance(self.timestamp, int) or self.timestamp < 1:
            raise ValidationError(f"Invalid timestamp: {self.timestamp}")

        if not isinstance(self.previous_hash, str) or len(self.previous_hash) != 64:
            raise ValidationError(f"Invalid previous_hash format: {self.previous_hash}")

        try:
            int(self.previous_hash, 16)
        except ValueError:
            raise ValidationError(f"previous_hash is not valid hex: {self.previous_hash}")

    def _compute_hash(self) -> str:
        """
        Compute SHA-256 hash of this entry.

        Hash includes:
        - entry_id
        - timestamp
        - bid_id
        - bid_hash
        - bidder_id
        - previous_hash

        This creates the chain link.

        Returns:
            SHA-256 hash as hex string
        """
        # Create canonical JSON representation for hashing
        entry_data = {
            'entry_id': self.entry_id,
            'timestamp': self.timestamp,
            'bid_id': self.bid_id,
            'bid_hash': self.bid_hash,
            'bidder_id': self.bidder_id,
            'previous_hash': self.previous_hash
        }

        # Sort keys for deterministic serialization
        json_str = json.dumps(entry_data, sort_keys=True, separators=(',', ':'))
        json_bytes = json_str.encode('utf-8')

        return sha256_hex(json_bytes)

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert entry to dictionary (for JSON serialization).

        Returns:
            Dict representation of entry
        """
        return {
            'entry_id': self.entry_id,
            'timestamp': self.timestamp,
            'bid_id': self.bid_id,
            'bid_hash': self.bid_hash,
            'bidder_id': self.bidder_id,
            'previous_hash': self.previous_hash,
            'entry_hash': self.entry_hash
        }

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> 'LedgerEntry':
        """
        Create entry from dictionary.

        Args:
            data: Dictionary with entry fields

        Returns:
            LedgerEntry instance

        Raises:
            ValidationError: If data is invalid
        """
        try:
            entry = LedgerEntry(
                entry_id=data['entry_id'],
                bid_id=data['bid_id'],
                bidder_id=data['bidder_id'],
                bid_hash=data['bid_hash'],
                timestamp=data.get('timestamp'),
                previous_hash=data.get('previous_hash')
            )
            return entry
        except KeyError as e:
            raise ValidationError(f"Missing required field in ledger entry: {str(e)}")
        except Exception as e:
            raise ValidationError(f"Failed to create entry from dict: {str(e)}")

    def verify_hash(self) -> bool:
        """
        Verify that entry_hash is correct.

        Call this after loading from storage to detect tampering.

        Returns:
            True if hash is valid, False if tampered
        """
        computed_hash = self._compute_hash()
        return computed_hash == self.entry_hash

    def __repr__(self) -> str:
        """String representation."""
        return (f"LedgerEntry(id={self.entry_id}, bid={self.bid_id}, "
                f"bidder={self.bidder_id}, hash={self.entry_hash[:12]}...)")

    def __eq__(self, other) -> bool:
        """Check equality."""
        if not isinstance(other, LedgerEntry):
            return False
        return (self.entry_id == other.entry_id and
                self.bid_id == other.bid_id and
                self.bidder_id == other.bidder_id and
                self.bid_hash == other.bid_hash and
                self.timestamp == other.timestamp and
                self.previous_hash == other.previous_hash and
                self.entry_hash == other.entry_hash)
