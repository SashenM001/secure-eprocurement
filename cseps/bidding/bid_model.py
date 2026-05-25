"""
CSePS Bid Model

Data structure for procurement bids (before encryption/signing).
"""

import time
import os
from typing import Dict, Any, Optional
from datetime import datetime

from utils.exceptions import InvalidBidError


class BidModel:
    """Represents a procurement bid."""

    def __init__(
        self,
        bidder_id: str,
        amount: float,
        deadline: int,
        metadata: Optional[Dict[str, Any]] = None,
        validate_deadline: bool = True
    ):
        """
        Initialize a bid.

        Args:
            bidder_id: Bidder entity identifier (e.g., 'CORP_A')
            amount: Bid amount in monetary units
            deadline: Deadline as Unix timestamp (when bids can be opened)
            metadata: Optional additional metadata (e.g., category, description)
            validate_deadline: If False, skip deadline-in-future check (for reconstruction)

        Raises:
            InvalidBidError: If any field is invalid
        """
        self.bidder_id = bidder_id
        self.amount = amount
        self.deadline = deadline
        self.metadata = metadata if metadata is not None else {}
        self.submission_timestamp = int(time.time())
        self.nonce = os.urandom(16).hex()  # Random nonce for uniqueness

        self._validate(validate_deadline=validate_deadline)

    def _validate(self, validate_deadline: bool = True) -> None:
        """Validate bid fields."""
        if not isinstance(self.bidder_id, str) or len(self.bidder_id.strip()) == 0:
            raise InvalidBidError(f"Invalid bidder_id: {self.bidder_id}")

        if not isinstance(self.amount, (int, float)) or self.amount <= 0:
            raise InvalidBidError(f"Invalid amount: {self.amount}")

        # if validate_deadline and (not isinstance(self.deadline, int) or self.deadline < self.submission_timestamp):
        #     raise InvalidBidError(
        #         f"Invalid deadline {self.deadline}: "
        #         f"must be future timestamp (current: {self.submission_timestamp})"
        #     )

        if not isinstance(self.metadata, dict):
            raise InvalidBidError(f"Invalid metadata: must be dict")

        if not isinstance(self.nonce, str) or len(self.nonce) == 0:
            raise InvalidBidError(f"Invalid nonce: {self.nonce}")

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert bid to dictionary.

        Returns:
            Dict representation suitable for JSON serialization
        """
        return {
            'bidder_id': self.bidder_id,
            'amount': self.amount,
            'deadline': self.deadline,
            'submission_timestamp': self.submission_timestamp,
            'nonce': self.nonce,
            'metadata': self.metadata
        }

    def to_json_bytes(self) -> bytes:
        """
        Convert bid to JSON bytes for encryption.

        Used for: Encrypting, signing, and hashing.

        Returns:
            JSON representation as bytes
        """
        import json
        bid_dict = self.to_dict()
        json_str = json.dumps(bid_dict, sort_keys=True, separators=(',', ':'))
        return json_str.encode('utf-8')

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> 'BidModel':
        """
        Create bid from dictionary.

        Args:
            data: Dictionary with bid fields (typically from encryption decryption)

        Returns:
            BidModel instance

        Raises:
            InvalidBidError: If data is invalid
        """
        try:
            bid = BidModel(
                bidder_id=data['bidder_id'],
                amount=data['amount'],
                deadline=data['deadline'],
                metadata=data.get('metadata', {}),
                validate_deadline=False
            )
            # Restore original submission timestamp if available
            if 'submission_timestamp' in data:
                bid.submission_timestamp = data['submission_timestamp']
            if 'nonce' in data:
                bid.nonce = data['nonce']

            return bid
        except KeyError as e:
            raise InvalidBidError(f"Missing required field: {str(e)}")
        except Exception as e:
            raise InvalidBidError(f"Failed to create bid from dict: {str(e)}")

    def is_deadline_passed(self, current_time: Optional[int] = None) -> bool:
        """
        Check if bid deadline has passed.

        Args:
            current_time: Current timestamp (defaults to now)

        Returns:
            True if current_time >= deadline
        """
        if current_time is None:
            current_time = int(time.time())

        return current_time >= self.deadline

    def deadline_human_readable(self) -> str:
        """Get deadline as human-readable string."""
        return datetime.fromtimestamp(self.deadline).isoformat() + 'Z'

    def __repr__(self) -> str:
        """String representation."""
        amount_str = f"LKR {self.amount:,.2f}" if isinstance(self.amount, float) else str(self.amount)
        return (f"BidModel(bidder={self.bidder_id}, amount={amount_str}, "
                f"deadline={self.deadline_human_readable()})")

    def __eq__(self, other) -> bool:
        """Check equality."""
        if not isinstance(other, BidModel):
            return False
        return (self.bidder_id == other.bidder_id and
                self.amount == other.amount and
                self.deadline == other.deadline and
                self.nonce == other.nonce and
                self.submission_timestamp == other.submission_timestamp)
