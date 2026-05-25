"""
CSePS Bid Verifier

Complete bid verification pipeline:
1. Check signature authenticity
2. Verify deadline
3. Threshold decrypt using shares
4. Validate decrypted content
5. Generate verification report
"""

import os
import time
from typing import Dict, List, Tuple

from bidding.bid_submission import BidSubmission
from verification.signature_verifier import SignatureVerifier
from verification.threshold_decryptor import ThresholdDecryptor
from ledger.ledger_storage import LedgerStorage
from utils.exceptions import (
    DeadlineNotPassedError, InvalidBidError, DecryptionError,
    InsufficientSharesError
)
from storage.file_manager import FileManager


class BidVerifier:
    """Complete bid verification and opening."""

    @staticmethod
    def verify_and_open_bid(
        bid_id: str,
        raw_shares: List[Dict],
        data_dir: str,
        allow_early_opening: bool = False
    ) -> Tuple[bool, Dict]:
        """
        Verify and decrypt a single bid.

        Process:
        1. Load bid file
        2. Verify signature
        3. Check deadline
        4. Threshold decrypt
        5. Validate decrypted bid

        Args:
            bid_id: Bid ID to open
            raw_shares: List of Shamir key shares
            data_dir: Data directory root
            allow_early_opening: Skip deadline check (for testing)

        Returns:
            Tuple of (success: bool, result_dict)

        Raises:
            DeadlineNotPassedError: If deadline not yet passed
        """
        try:
            result = {
                'bid_id': bid_id,
                'success': False,
                'errors': [],
                'details': {}
            }

            # Step 1: Load bid file
            try:
                bid_file_data = BidSubmission.load_bid_file(bid_id, data_dir)
            except Exception as e:
                result['errors'].append(f"Could not load bid file: {str(e)}")
                return False, result

            result['details']['bidder_id'] = bid_file_data['bidder_id']
            result['details']['submission_timestamp'] = bid_file_data['submission_timestamp']
            result['details']['deadline'] = bid_file_data['deadline']

            # Step 2: Verify signature
            try:
                sig_valid, sig_message = SignatureVerifier.verify_bid_signature(
                    bid_file_data, data_dir
                )
                result['details']['signature_valid'] = sig_valid

                if not sig_valid:
                    result['errors'].append(f"Signature verification failed: {sig_message}")
                    return False, result
            except Exception as e:
                result['errors'].append(f"Signature verification error: {str(e)}")
                return False, result

            # Step 3: Verify deadline
            current_time = int(time.time())
            deadline = bid_file_data['deadline']

            if not allow_early_opening and current_time < deadline:
                msg = (f"Deadline not yet passed. Current: {current_time}, "
                       f"Deadline: {deadline}")
                result['errors'].append(msg)
                return False, result

            result['details']['deadline_passed'] = True

            # Step 4: Threshold decrypt
            try:
                encrypted_bid = bid_file_data['encrypted_bid']
                decrypted_bid, decryption_metadata = ThresholdDecryptor.decrypt_bid_with_threshold(
                    encrypted_bid,
                    raw_shares,
                    data_dir
                )
                result['details']['decryption'] = decryption_metadata
            except InsufficientSharesError as e:
                result['errors'].append(f"Insufficient shares: {str(e)}")
                return False, result
            except DecryptionError as e:
                result['errors'].append(f"Decryption failed: {str(e)}")
                return False, result
            except Exception as e:
                result['errors'].append(f"Decryption error: {str(e)}")
                return False, result

            # Step 5: Validate decrypted bid
            try:
                verified_bid = decrypted_bid
                result['details']['decrypted_amount'] = verified_bid.amount
                result['details']['decrypted_deadline'] = verified_bid.deadline
                result['details']['opened_at'] = int(time.time())
            except Exception as e:
                result['errors'].append(f"Decrypted bid validation failed: {str(e)}")
                return False, result

            result['success'] = True
            return True, result

        except Exception as e:
            if 'errors' in result:
                result['errors'].append(f"Unexpected error: {str(e)}")
            return False, {'bid_id': bid_id, 'success': False, 'error': str(e)}

    @staticmethod
    def open_bids_after_deadline(
        deadline_timestamp: int,
        raw_shares: List[Dict],
        data_dir: str
    ) -> Dict:
        """
        Open all bids whose deadline has passed.

        Args:
            deadline_timestamp: Deadline threshold (open bids with deadline <= this)
            raw_shares: List of manual share dictionaries
            data_dir: Data directory root

        Returns:
            Dict with results
        """
        results = {
            'deadline': deadline_timestamp,
            'current_time': int(time.time()),
            'total_bids_processed': 0,
            'bids_opened': 0,
            'bids_failed': 0,
            'details': []
        }

        # Get all submitted bids
        submitted_bids = BidSubmission.list_submitted_bids(data_dir)

        for bid_summary in submitted_bids:
            try:
                bid_id = bid_summary['bid_id']
                bid_deadline = bid_summary['deadline']

                # Only process bids with deadline <= specified threshold
                if bid_deadline <= deadline_timestamp:
                    results['total_bids_processed'] += 1

                    success, result = BidVerifier.verify_and_open_bid(
                        bid_id,
                        raw_shares,
                        data_dir,
                        allow_early_opening=True  # Already verified deadline
                    )

                    if success:
                        results['bids_opened'] += 1
                        result['status'] = 'OPENED'
                    else:
                        results['bids_failed'] += 1
                        result['status'] = 'FAILED'

                    results['details'].append(result)

            except Exception as e:
                results['bids_failed'] += 1
                results['details'].append({
                    'bid_id': bid_summary['bid_id'],
                    'status': 'ERROR',
                    'error': str(e)
                })

        return results

    @staticmethod
    def generate_verification_report(results: Dict, output_path: str = None) -> str:
        """
        Generate verification report from opening results.

        Args:
            results: Dict from open_bids_after_deadline
            output_path: Optional CSV output path

        Returns:
            Report as CSV string or path if output_path provided
        """
        headers = ['bid_id', 'bidder_id', 'amount', 'signature_valid', 'decrypted_at', 'status']
        rows = []

        for detail in results.get('details', []):
            row = [
                detail.get('bid_id', ''),
                detail.get('details', {}).get('bidder_id', ''),
                detail.get('details', {}).get('decrypted_amount', ''),
                detail.get('details', {}).get('signature_valid', False),
                detail.get('details', {}).get('opened_at', ''),
                detail.get('status', '')
            ]
            rows.append(row)

        if output_path:
            FileManager.write_csv(output_path, headers, rows)
            return output_path
        else:
            # Return as CSV string
            csv_lines = [','.join(str(h) for h in headers)]
            csv_lines.extend([','.join(str(v) for v in row) for row in rows])
            return '\n'.join(csv_lines)

    @staticmethod
    def verify_all_signatures(data_dir: str) -> Dict:
        """
        Verify all bid signatures (before opening).

        Args:
            data_dir: Data directory root

        Returns:
            Dict with verification results
        """
        return SignatureVerifier.verify_all_bids(data_dir)
