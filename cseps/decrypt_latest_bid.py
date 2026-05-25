#!/usr/bin/env python3
"""
Test: Decrypt a real bid file and check the amount
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bidding.bid_encryptor import BidEncryptor
from key_mgmt.threshold_manager import ThresholdManager
from key_mgmt.key_storage import KeyStorage
from bidding.bid_submission import BidSubmission

DATA_DIR = './data'

def decrypt_latest_bid():
    print("=" * 80)
    print("DECRYPTING LATEST BID TO CHECK AMOUNT")
    print("=" * 80)

    # Get latest bid file
    bids_dir = os.path.join(DATA_DIR, 'bids')
    if not os.path.exists(bids_dir):
        print("❌ No bids directory")
        return

    bid_files = sorted([f for f in os.listdir(bids_dir) if f.endswith('.json')])
    if not bid_files:
        print("❌ No bid files found")
        return

    latest_bid_file = bid_files[-1]
    bid_id = latest_bid_file.replace('.json', '')

    print(f"\n📄 Latest bid file: {latest_bid_file}\n")

    try:
        # Load bid file
        bid_data = BidSubmission.load_bid_file(bid_id, DATA_DIR)
        encrypted_bid = bid_data['encrypted_bid']

        print(f"Encrypted bid structure: {list(encrypted_bid.keys())}")
        print(f"Ciphertext (first 50 chars): {encrypted_bid['ciphertext'][:50]}...")
        print(f"Tag: {encrypted_bid['tag']}")

        # Try to decrypt without government key (will fail but let's see the error)
        # Actually, let me try to get shares from somewhere...

        # Check if shares exist in data dir
        shares_dir = os.path.join(DATA_DIR, 'keys/shares')
        if not os.path.exists(shares_dir):
            print(f"\n❌ Shares directory doesn't exist: {shares_dir}")
            print("\nℹ️  To decrypt, you need to provide Shamir shares manually.")
            print("   Shares are displayed during 'keygen' and should be saved by parties.")
            print("\n   Without shares, we cannot reconstruct the government private key.")
            print("   Therefore, we cannot decrypt the bid amount.")
            return

        # Get shares
        share_files = sorted([f for f in os.listdir(shares_dir) if f.endswith('.json')])
        if len(share_files) < 2:
            print(f"\n❌ Not enough share files. Found: {len(share_files)}, Need: 2")
            return

        shares_list = []
        for share_file in share_files[:2]:
            share_path = os.path.join(shares_dir, share_file)
            with open(share_path, 'r') as f:
                share_data = json.load(f)
                if 'shares' in share_data:
                    shares_list.extend(share_data['shares'])
                    print(f"✅ Loaded shares from {share_file}: {len(share_data['shares'])} shares")

        if len(shares_list) < 2:
            print(f"\n❌ Extracted shares: {len(shares_list)}, Need: 2")
            return

        print(f"\n✅ Total shares available: {len(shares_list)}\n")

        # Reconstruct government key
        print("🔑 Reconstructing government private key from shares...")
        gov_private_key = ThresholdManager.reconstruct_government_key_from_shares(shares_list)
        print("✅ Key reconstructed successfully\n")

        # Decrypt bid
        print("🔓 Decrypting bid...")
        decrypted_bid = BidEncryptor.decrypt_bid(encrypted_bid, gov_private_key)
        print("✅ Bid decrypted successfully\n")

        # Show amount
        print("=" * 80)
        print("DECRYPTED BID DETAILS:")
        print("=" * 80)
        print(f"Bidder ID: {decrypted_bid.bidder_id}")
        print(f"Amount: {decrypted_bid.amount}")
        print(f"Amount (type): {type(decrypted_bid.amount)}")
        print(f"Deadline: {decrypted_bid.deadline}")
        print(f"Metadata: {decrypted_bid.metadata}")
        print()
        print("Full BidModel dict:")
        print(json.dumps(decrypted_bid.to_dict(), indent=2))

        # Check if amount is correct
        print("\n" + "=" * 80)
        if isinstance(decrypted_bid.amount, (int, float)):
            print(f"✅ Amount is numeric: {decrypted_bid.amount}")
        else:
            print(f"❌ Amount is NOT numeric! Type: {type(decrypted_bid.amount)}")

    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()

if __name__ == '__main__':
    decrypt_latest_bid()
