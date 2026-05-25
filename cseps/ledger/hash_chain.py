"""
CSePS Hash Chain

Append-only linked list of ledger entries.
Validates chain integrity: each entry references previous entry's hash.
"""

from typing import List, Dict, Optional, Tuple

from .ledger_entry import LedgerEntry
from utils.exceptions import (
    InvalidHashChainError, LedgerCorruptedError, BidNotInLedgerError,
    ValidationError
)


class HashChain:
    """Manages an append-only hash chain of ledger entries."""

    def __init__(self, entries: List[LedgerEntry] = None):
        """
        Initialize hash chain.

        Args:
            entries: Optional list of existing entries (loaded from storage)

        Raises:
            InvalidHashChainError: If chain is corrupted
        """
        self.entries = entries if entries is not None else []
        if self.entries:
            self._validate_chain()

    def append_entry(self, new_entry: LedgerEntry) -> None:
        """
        Append new entry to chain.

        New entry must link to the last entry in the chain.

        Args:
            new_entry: Entry to append

        Raises:
            InvalidHashChainError: If entry doesn't link correctly
            ValidationError: If entry is invalid
        """
        # Validate entry
        if not new_entry.verify_hash():
            raise ValidationError(
                f"Entry {new_entry.entry_id} has invalid hash: "
                f"expected {new_entry.entry_hash}, "
                f"computed {new_entry._compute_hash()}"
            )

        # Check chain link
        if len(self.entries) > 0:
            last_entry = self.entries[-1]
            expected_previous_hash = last_entry.entry_hash

            if new_entry.previous_hash != expected_previous_hash:
                raise InvalidHashChainError(
                    f"Entry {new_entry.entry_id} does not link to previous entry. "
                    f"Expected previous_hash={expected_previous_hash}, "
                    f"got {new_entry.previous_hash}"
                )

        # Check entry_id is sequential
        expected_entry_id = len(self.entries) + 1
        if new_entry.entry_id != expected_entry_id:
            raise ValidationError(
                f"Entry ID must be {expected_entry_id}, got {new_entry.entry_id}"
            )

        # All checks passed, append
        self.entries.append(new_entry)

    def validate_chain(self) -> Tuple[bool, List[str]]:
        """
        Validate entire chain integrity.

        Checks:
        1. Each entry's hash is correct
        2. Each entry links to previous entry
        3. Entry IDs are sequential
        4. No gaps or reordering

        Returns:
            Tuple of (is_valid, error_messages)
            - is_valid: True if chain is intact
            - error_messages: List of validation errors (empty if valid)
        """
        errors = []

        if len(self.entries) == 0:
            return True, []

        # Check first entry
        if self.entries[0].previous_hash != '0' * 64:
            errors.append(f"First entry does not have zero previous_hash")

        # Check each entry
        for i, entry in enumerate(self.entries):
            # Verify hash
            if not entry.verify_hash():
                errors.append(
                    f"Entry {entry.entry_id} has invalid hash"
                )

            # Verify entry_id is sequential
            if entry.entry_id != i + 1:
                errors.append(
                    f"Entry at position {i} has ID {entry.entry_id}, expected {i + 1}"
                )

            # Verify chain link
            if i > 0:
                previous_entry = self.entries[i - 1]
                if entry.previous_hash != previous_entry.entry_hash:
                    errors.append(
                        f"Entry {entry.entry_id} does not link to entry {previous_entry.entry_id}"
                    )

        return len(errors) == 0, errors

    def _validate_chain(self) -> None:
        """
        Validate chain on initialization.

        Raises:
            InvalidHashChainError: If chain is corrupted
        """
        is_valid, errors = self.validate_chain()
        if not is_valid:
            raise InvalidHashChainError(
                f"Hash chain is corrupted: {'; '.join(errors)}"
            )

    def get_entry_by_id(self, entry_id: int) -> Optional[LedgerEntry]:
        """
        Find entry by ID.

        Args:
            entry_id: Entry ID to find

        Returns:
            Entry if found, None otherwise
        """
        for entry in self.entries:
            if entry.entry_id == entry_id:
                return entry
        return None

    def get_entry_by_bid_id(self, bid_id: str) -> Optional[LedgerEntry]:
        """
        Find entry by bid ID.

        Args:
            bid_id: Bid ID to find

        Returns:
            Entry if found, None otherwise

        Raises:
            BidNotInLedgerError: If bid is not in ledger
        """
        for entry in self.entries:
            if entry.bid_id == bid_id:
                return entry

        raise BidNotInLedgerError(f"Bid {bid_id} not found in ledger")

    def get_entries_by_bidder(self, bidder_id: str) -> List[LedgerEntry]:
        """
        Find all entries for a specific bidder.

        Args:
            bidder_id: Bidder identifier

        Returns:
            List of entries for this bidder
        """
        return [entry for entry in self.entries if entry.bidder_id == bidder_id]

    def get_entries_after_timestamp(self, timestamp: int) -> List[LedgerEntry]:
        """
        Get all entries submitted after a timestamp.

        Args:
            timestamp: Unix timestamp

        Returns:
            List of entries with submission_timestamp > given timestamp
        """
        return [entry for entry in self.entries if entry.timestamp > timestamp]

    def get_tail_hash(self) -> str:
        """
        Get hash of the last entry in the chain (for external verification).

        This is the "current state" of the ledger.

        Returns:
            Entry hash of the last entry, or zero hash if empty
        """
        if len(self.entries) == 0:
            return '0' * 64
        return self.entries[-1].entry_hash

    def get_chain_root(self) -> str:
        """Get the ledger's current root hash (same as tail hash)."""
        return self.get_tail_hash()

    def get_proof_of_inclusion(self, bid_id: str) -> Dict:
        """
        Generate proof that a bid is in the ledger.

        Returns:
            Dict with:
            - entry_id: Position in ledger
            - entry: The entry itself
            - chain_root: Current chain root hash
        """
        entry = self.get_entry_by_bid_id(bid_id)
        return {
            'entry_id': entry.entry_id,
            'entry': entry.to_dict(),
            'chain_root': self.get_chain_root(),
            'position': entry.entry_id - 1  # 0-indexed
        }

    def to_list(self) -> List[Dict]:
        """Convert chain to list of dicts (for JSON serialization)."""
        return [entry.to_dict() for entry in self.entries]

    @staticmethod
    def from_list(data: List[Dict]) -> 'HashChain':
        """
        Create hash chain from list of dicts.

        Args:
            data: List of entry dicts (from JSON)

        Returns:
            HashChain instance

        Raises:
            InvalidHashChainError: If chain is corrupted
        """
        try:
            entries = [LedgerEntry.from_dict(item) for item in data]
            return HashChain(entries)
        except Exception as e:
            raise InvalidHashChainError(f"Failed to load hash chain: {str(e)}")

    def __len__(self) -> int:
        """Number of entries in chain."""
        return len(self.entries)

    def __repr__(self) -> str:
        """String representation."""
        tail = self.get_tail_hash()[:8] if len(self.entries) > 0 else "empty"
        return f"HashChain(entries={len(self.entries)}, tail={tail}...)"
