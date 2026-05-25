#!/usr/bin/env python3
"""
CSePS: Cryptographically Secure Government e-Procurement System

Main CLI entry point for bid submission, verification, and ledger management.
"""

import sys
import os
import json
import argparse
import time
from datetime import datetime

# Add cseps directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from key_mgmt.key_generator import KeyGenerator
from key_mgmt.threshold_manager import ThresholdManager
from bidding.bid_submission import BidSubmission
from verification.signature_verifier import SignatureVerifier
from verification.threshold_decryptor import ThresholdDecryptor
from verification.bid_verifier import BidVerifier
from ledger.ledger_storage import LedgerStorage
from storage.file_manager import FileManager


class CSePS_CLI:
    """Command-line interface for CSePS."""

    def __init__(self, data_dir: str = './data'):
        """Initialize CLI with data directory."""
        self.data_dir = data_dir
        FileManager.ensure_directory(os.path.join(data_dir, 'ledger'))

    def cmd_keygen(self, args):
        """Generate system keys and Shamir shares."""
        print("🔐 Generating ECDSA P-256 keys...")

        try:
            results = KeyGenerator.generate_all_system_keys(self.data_dir, num_parties=3)

            print("\n✅ Key Generation Complete")
            print(f"  Government key ID: {results['government']['key_id']}")
            print(f"  Government public key: {results['government']['public_key_path']}")

            print("\n✅ Shamir Shares Created")
            for party_id, share_file in results['government']['shares'].items():
                print(f"  {party_id}: {share_file}")

            config = ThresholdManager.get_threshold_config()
            print(f"\nThreshold Configuration: {config['scheme']}")

            return True
        except Exception as e:
            print(f"\n❌ Error: {str(e)}")
            return False

    def cmd_submit_bid(self, args):
        """Submit encrypted & signed bid."""
        print("\n📝 Submitting Bid...")

        try:
            success, message, details = BidSubmission.submit_bid(
                bidder_id=args.bidder,
                amount=args.amount,
                deadline=int(args.deadline),
                data_dir=self.data_dir,
                metadata=json.loads(args.metadata) if args.metadata else None
            )

            if success:
                print(f"\n✅ {message}")
                print(f"  Bid ID: {details['bid_id']}")
                print(f"  Bidder: {args.bidder}")
                print(f"  Amount: {args.amount}")
                print(f"  Deadline: {details['deadline_human']}")
                print(f"  File: {details['bid_file']}")
                return True
            else:
                print(f"\n❌ {message}")
                return False
        except Exception as e:
            print(f"\n❌ Error: {str(e)}")
            return False

    def cmd_list_bids(self, args):
        """List submitted bids."""
        try:
            bids = BidSubmission.list_submitted_bids(self.data_dir)

            if not bids:
                print("\n📋 No bids submitted yet")
                return True

            print(f"\n📋 Submitted Bids ({len(bids)} total)")
            print("-" * 80)
            print(f"{'Bid ID':<20} {'Bidder':<15} {'Deadline':<25} {'Status':<10}")
            print("-" * 80)

            for bid in bids:
                deadline_str = datetime.fromtimestamp(bid['deadline']).isoformat()
                print(f"{bid['bid_id']:<20} {bid['bidder_id']:<15} {deadline_str:<25} {bid['status']:<10}")

            return True
        except Exception as e:
            print(f"\n❌ Error: {str(e)}")
            return False

    def cmd_verify_signatures(self, args):
        """Verify all bid signatures."""
        print("\n🔏 Verifying Bid Signatures...")

        try:
            results = SignatureVerifier.verify_all_bids(self.data_dir)

            print(f"\nVerification Results:")
            print(f"  Total: {results['total']}")
            print(f"  Valid: {results['valid']}")
            print(f"  Invalid: {results['invalid']}")
            print(f"  Errors: {results['errors']}")

            if results['details']:
                print(f"\nDetails:")
                for detail in results['details']:
                    status_icon = "✅" if detail['status'] == 'VALID' else "❌"
                    print(f"  {status_icon} {detail['bid_id']}: {detail['message']}")

            return results['invalid'] == 0 and results['errors'] == 0
        except Exception as e:
            print(f"\n❌ Error: {str(e)}")
            return False

    def cmd_open_bids(self, args):
        """Open bids after deadline using threshold decryption."""
        print("\n🔓 Opening Bids After Deadline...")

        try:
            deadline_timestamp = int(args.deadline)
            party_ids = ['party_1', 'party_2', 'party_3']

            results = BidVerifier.open_bids_after_deadline(
                deadline_timestamp,
                party_ids,
                self.data_dir
            )

            print(f"\nBid Opening Results:")
            print(f"  Deadline: {datetime.fromtimestamp(results['deadline']).isoformat()}Z")
            print(f"  Current Time: {datetime.fromtimestamp(results['current_time']).isoformat()}Z")
            print(f"  Processed: {results['total_bids_processed']}")
            print(f"  Opened: {results['bids_opened']}")
            print(f"  Failed: {results['bids_failed']}")

            if results['details']:
                print(f"\nDetails:")
                for detail in results['details']:
                    status_icon = "✅" if detail['status'] == 'OPENED' else "❌"
                    bid_id = detail['bid_id']
                    print(f"  {status_icon} {bid_id}: {detail.get('status', 'UNKNOWN')}")

            return results['bids_failed'] == 0
        except Exception as e:
            print(f"\n❌ Error: {str(e)}")
            return False

    def cmd_audit_ledger(self, args):
        """Audit hash chain integrity."""
        print("\n📋 Auditing Ledger Integrity...")

        try:
            chain = LedgerStorage.load_ledger(self.data_dir)
            is_valid, errors = chain.validate_chain()

            print(f"\nLedger Audit Results:")
            print(f"  Entries: {len(chain.entries)}")
            print(f"  Integrity: {'✅ VALID' if is_valid else '❌ CORRUPTED'}")

            if errors:
                print(f"\nErrors:")
                for error in errors:
                    print(f"  ❌ {error}")
            else:
                print(f"  Chain Root (Tail Hash): {chain.get_chain_root()}")

            return is_valid
        except Exception as e:
            print(f"\n❌ Error: {str(e)}")
            return False

    def cmd_export_ledger(self, args):
        """Export ledger as CSV."""
        print("\n📊 Exporting Ledger...")

        try:
            output_format = args.format or 'csv'
            output_path = args.output

            if output_format == 'csv':
                if not output_path:
                    output_path = os.path.join(
                        self.data_dir,
                        f"ledger_export_{int(time.time())}.csv"
                    )

                LedgerStorage.export_ledger_csv(self.data_dir, output_path)
                print(f"\n✅ Ledger exported to: {output_path}")
            else:
                print(f"\n❌ Unknown format: {output_format}")
                return False

            return True
        except Exception as e:
            print(f"\n❌ Error: {str(e)}")
            return False

    def cmd_ledger_stats(self, args):
        """Get ledger statistics."""
        try:
            stats = LedgerStorage.get_ledger_stats(self.data_dir)

            print(f"\n📊 Ledger Statistics:")
            print(f"  Total Entries: {stats.get('total_entries', 0)}")
            print(f"  Total Bids: {stats.get('total_bids', 0)}")
            print(f"  Unique Bidders: {stats.get('unique_bidders', 0)}")

            if 'bidders' in stats:
                print(f"  Bidders: {', '.join(stats['bidders'])}")

            print(f"  Integrity Status: {stats.get('integrity_status', 'unknown')}")
            print(f"  Chain Root: {stats.get('chain_root', 'N/A')[:16]}...")

            return True
        except Exception as e:
            print(f"\n❌ Error: {str(e)}")
            return False

    def cmd_show_config(self, args):
        """Show system configuration."""
        print("\n⚙️  CSePS Configuration")
        print("=" * 50)
        print(f"Version: 1.0.0")
        print(f"Data Directory: {self.data_dir}")

        config = ThresholdManager.get_threshold_config()
        print(f"\nCryptography:")
        print(f"  Curve: P-256 (SECP256R1)")
        print(f"  Signing: ECDSA-SHA256")
        print(f"  Encryption: ECIES")
        print(f"  Hash: SHA-256")

        print(f"\nThreshold Scheme:")
        print(f"  Scheme: {config['scheme']}")
        print(f"  Threshold: {config['threshold']}")
        print(f"  Total Shares: {config['total_shares']}")

        return True

    def cmd_health_check(self, args):
        """Check system health."""
        print("\n🏥 System Health Check")
        print("=" * 50)

        all_good = True

        # Check keys
        try:
            from key_mgmt.key_storage import KeyStorage
            KeyStorage.load_government_public_key(self.data_dir)
            print("✅ Government keys present")
        except Exception as e:
            print(f"❌ Keys: {str(e)}")
            all_good = False

        # Check ledger
        try:
            chain = LedgerStorage.load_ledger(self.data_dir)
            is_valid, _ = chain.validate_chain()
            status = "✅ Ledger valid" if is_valid else "❌ Ledger corrupted"
            print(status)
        except:
            print("ℹ️  Ledger not initialized")

        # Check shares
        share_status = ThresholdManager.verify_shares(self.data_dir)
        available = sum(1 for v in share_status.values() if v)
        print(f"{'✅' if available >= 2 else '⚠️ '} Shares available: {available}/3")

        print(f"\n{'✅ System healthy' if all_good else '⚠️  Some issues detected'}")
        return all_good


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='CSePS: Cryptographically Secure Government e-Procurement System'
    )
    parser.add_argument('--data-dir', default='./data', help='Data directory root')

    subparsers = parser.add_subparsers(dest='command', help='Command to execute')

    # keygen command
    subparsers.add_parser('keygen', help='Generate system keys and Shamir shares')

    # submit-bid command
    submit_parser = subparsers.add_parser('submit-bid', help='Submit encrypted & signed bid')
    submit_parser.add_argument('--bidder', required=True, help='Bidder ID')
    submit_parser.add_argument('--amount', type=float, required=True, help='Bid amount')
    submit_parser.add_argument('--deadline', required=True, help='Deadline as Unix timestamp')
    submit_parser.add_argument('--metadata', help='Optional JSON metadata')

    # list-bids command
    subparsers.add_parser('list-bids', help='List submitted bids')

    # verify-signatures command
    subparsers.add_parser('verify-signatures', help='Verify all bid signatures')

    # open-bids command
    open_parser = subparsers.add_parser('open-bids', help='Open bids after deadline')
    open_parser.add_argument('--deadline', required=True, help='Deadline as Unix timestamp')

    # audit-ledger command
    subparsers.add_parser('audit-ledger', help='Audit ledger integrity')

    # export-ledger command
    export_parser = subparsers.add_parser('export-ledger', help='Export ledger')
    export_parser.add_argument('--format', default='csv', help='Export format')
    export_parser.add_argument('--output', help='Output file path')

    # ledger-stats command
    subparsers.add_parser('ledger-stats', help='Show ledger statistics')

    # show-config command
    subparsers.add_parser('show-config', help='Show system configuration')

    # health-check command
    subparsers.add_parser('health-check', help='Check system health')

    args = parser.parse_args()

    cli = CSePS_CLI(data_dir=args.data_dir)

    if not args.command:
        parser.print_help()
        return 1

    # Route to command handler
    handler = getattr(cli, f'cmd_{args.command.replace("-", "_")}', None)
    if handler:
        success = handler(args)
        return 0 if success else 1
    else:
        print(f"Unknown command: {args.command}")
        return 1


if __name__ == '__main__':
    sys.exit(main())
