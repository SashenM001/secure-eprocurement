#!/usr/bin/env python3
"""
CSEPS REST API Server
Connects the backend system to frontend applications via HTTP REST API

Run this server:
    python cseps_api.py

Then access API at:
    http://localhost:5050
"""

from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
import os
import sys
import json
import time
from datetime import datetime, timedelta
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from key_mgmt.key_generator import KeyGenerator
from bidding.bid_submission import BidSubmission
from verification.bid_verifier import BidVerifier
from ledger.ledger_storage import LedgerStorage
from ledger.hash_chain import HashChain
from verification.signature_verifier import SignatureVerifier

# Initialize Flask app
app = Flask(__name__)

# Configure CORS with explicit settings
CORS(app, 
     resources={r"/*": {
         "origins": "*",
         "methods": ["GET", "POST", "OPTIONS"],
         "allow_headers": ["Content-Type"],
         "supports_credentials": False
     }}
)

# Data directory
DATA_DIR = './data'
FRONTEND_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'frontend')


# ============================================================================
# FRONTEND SERVING
# ============================================================================

@app.route('/', methods=['GET'])
def root():
    """Root endpoint - serve welcome message"""
    return jsonify({
        'status': 'welcome',
        'message': 'CSePS API Server is running!',
        'api': 'Available at GET /api',
        'frontend': 'Open http://localhost:5050/frontend',
        'health_check': 'GET /api/health'
    }), 200


@app.route('/frontend', methods=['GET'])
@app.route('/frontend/', methods=['GET'])
def serve_frontend_index():
    """Serve frontend index.html"""
    frontend_file = os.path.join(FRONTEND_DIR, 'index.html')
    if os.path.exists(frontend_file):
        return send_file(frontend_file, mimetype='text/html')
    return jsonify({
        'status': 'error',
        'message': 'Frontend not found',
        'frontend_dir': FRONTEND_DIR,
        'looking_for': frontend_file
    }), 404


@app.route('/frontend/<path:filename>', methods=['GET'])
def serve_frontend_assets(filename):
    """Serve frontend assets (CSS, JS, etc)"""
    file_path = os.path.join(FRONTEND_DIR, filename)
    if os.path.exists(file_path):
        if filename.endswith('.html'):
            return send_file(file_path, mimetype='text/html')
        elif filename.endswith('.css'):
            return send_file(file_path, mimetype='text/css')
        elif filename.endswith('.js'):
            return send_file(file_path, mimetype='text/javascript')
        else:
            return send_file(file_path)
    return jsonify({'error': 'File not found'}), 404


# ============================================================================
# SYSTEM ENDPOINTS
# ============================================================================

@app.route('/api/health', methods=['GET'])
def health_check():
    """Check system health status"""
    try:
        # Check if keys exist
        gov_key_path = os.path.join(DATA_DIR, 'keys/system/gov_public.json')
        if not os.path.exists(gov_key_path):
            return jsonify({
                'status': 'unhealthy',
                'message': 'Government keys not initialized',
                'reason': 'Run /api/init first'
            }), 200
        
        # Check ledger
        ledger_dir = os.path.join(DATA_DIR, 'ledger')
        ledger_path = os.path.join(ledger_dir, 'ledger.json')
        if not os.path.exists(ledger_path):
            return jsonify({
                'status': 'unhealthy',
                'message': 'Ledger not initialized',
                'reason': 'Run /api/init first'
            }), 200
        
        # Check shares
        shares_dir = os.path.join(DATA_DIR, 'keys/shares')
        shares_count = 0
        if os.path.exists(shares_dir):
            shares_count = len([f for f in os.listdir(shares_dir) if f.endswith('.json')])
        
        return jsonify({
            'status': 'healthy',
            'message': 'System is operational',
            'details': {
                'government_keys': 'present',
                'ledger': 'initialized',
                'threshold_shares': f'{shares_count}/3',
                'timestamp': datetime.now().isoformat()
            }
        }), 200
    
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 200

@app.route('/favicon.ico')
def favicon():
    """Return an empty 204 No Content for favicon requests to suppress browser 404s."""
    return '', 204


@app.route('/api/init', methods=['POST'])
def initialize_system():
    """Initialize system - generate all keys"""
    try:
        # Clean old data if exists
        if os.path.exists(DATA_DIR):
            import shutil
            shutil.rmtree(DATA_DIR)
        
        # Generate government keys
        gov_keys = KeyGenerator.generate_government_keys(DATA_DIR)
        
        # Generate bidder keys
        for bidder in ['CORP_A', 'CORP_B', 'CORP_C']:
            KeyGenerator.generate_bidder_keys(bidder, DATA_DIR)
        
        # Generate threshold party keys
        for i in range(1, 4):
            KeyGenerator.generate_threshold_party_keys(f'party_{i}', DATA_DIR)
        
        return jsonify({
            'status': 'success',
            'message': 'System initialized successfully',
            'details': {
                'government_keys': 'ECDSA P-256 generated',
                'shamir_shares': '2-of-3 threshold created',
                'government_shares': gov_keys.get('shares', {}),
                'bidder_keys': ['CORP_A', 'CORP_B', 'CORP_C'],
                'threshold_parties': ['party_1', 'party_2', 'party_3']
            }
        }), 200
    
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/config', methods=['GET'])
def get_config():
    """Get system configuration"""
    return jsonify({
        'system': 'CSePS v1.0.0',
        'description': 'Cryptographically Secure e-Procurement System',
        'cryptography': {
            'signature_algorithm': 'ECDSA P-256 (FIPS 186-5)',
            'signing_hash': 'SHA-256',
            'encryption_scheme': 'ECIES (Elliptic Curve Integrated Encryption Scheme)',
            'symmetric_cipher': 'AES-256-GCM',
            'hash_algorithm': 'SHA-256 (FIPS 180-4)',
            'key_agreement': 'ECDH (Elliptic Curve Diffie-Hellman)'
        },
        'threshold_scheme': {
            'name': 'Shamir Secret Sharing',
            'threshold': '2-of-3',
            'total_shares': 3,
            'parties': ['party_1', 'party_2', 'party_3']
        },
        'security_model': 'Zero-Admin-Cheat (Non-Custodial)',
        'features': [
            'Encrypted bid submission',
            'Digital signature verification',
            'Hash chain (append-only ledger)',
            'Threshold-based decryption',
            'Tamper detection',
            'Auction winner determination'
        ]
    }), 200


# ============================================================================
# BIDDING ENDPOINTS
# ============================================================================

@app.route('/api/bids/submit', methods=['POST'])
def submit_bid():
    """Submit a new bid"""
    try:
        data = request.get_json()
        
        # Validate input
        required = ['bidder', 'amount']
        if not all(key in data for key in required):
            return jsonify({
                'status': 'error',
                'message': f'Missing required fields: {required}'
            }), 400
        
        bidder = data['bidder']
        amount = float(data['amount'])
        # If deadline is missing, default to current time (we don't use it from frontend anymore)
        deadline = int(data.get('deadline', time.time()))
        metadata = data.get('metadata', {})
        
        # Submit bid
        success, msg, details = BidSubmission.submit_bid(bidder, amount, deadline, DATA_DIR, metadata)
        
        if success:
            return jsonify({
                'status': 'success',
                'message': 'Bid submitted successfully',
                'bid_id': details['bid_id'],
                'bidder': bidder,
                'amount': amount,
                'deadline': deadline,
                'timestamp': datetime.now().isoformat()
            }), 201
        else:
            return jsonify({
                'status': 'error',
                'message': msg
            }), 400
    
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/bids/list', methods=['GET'])
def list_bids():
    """List all submitted bids (encrypted)"""
    try:
        bids_dir = os.path.join(DATA_DIR, 'bids')
        
        if not os.path.exists(bids_dir):
            return jsonify({
                'status': 'success',
                'total_bids': 0,
                'bids': []
            }), 200
        
        bids = []
        for bid_file in sorted(os.listdir(bids_dir)):
            if bid_file.endswith('.json'):
                bid_path = os.path.join(bids_dir, bid_file)
                with open(bid_path, 'r') as f:
                    bid_data = json.load(f)
                    bids.append({
                        'bid_id': bid_data.get('bid_id'),
                        'bidder': bid_data.get('bidder_id'),
                        'deadline': bid_data.get('deadline'),
                        'status': 'encrypted',
                        'amount_visible': False
                    })
        
        return jsonify({
            'status': 'success',
            'total_bids': len(bids),
            'bids': bids
        }), 200
    
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/bids/get/<bid_id>', methods=['GET'])
def get_bid(bid_id):
    """Get specific bid details (encrypted until deadline)"""
    try:
        bid_path = os.path.join(DATA_DIR, f'bids/{bid_id}.json')
        
        if not os.path.exists(bid_path):
            return jsonify({
                'status': 'error',
                'message': f'Bid {bid_id} not found'
            }), 404
        
        with open(bid_path, 'r') as f:
            bid_data = json.load(f)
        
        return jsonify({
            'status': 'success',
            'bid_id': bid_data.get('bid_id'),
            'bidder': bid_data.get('bidder_id'),
            'deadline': bid_data.get('deadline'),
            'status': 'encrypted',
            'timestamp': bid_data.get('timestamp'),
            'encrypted': True,
            'message': 'Bid is encrypted until deadline'
        }), 200
    
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


# ============================================================================
# VERIFICATION ENDPOINTS
# ============================================================================

@app.route('/api/verify/signatures', methods=['GET'])
def verify_all_signatures():
    """Verify all bid signatures"""
    try:
        results = SignatureVerifier.verify_all_bids(DATA_DIR)
        
        return jsonify({
            'status': 'success',
            'message': 'Signature verification complete',
            'summary': {
                'total': results.get('total', 0),
                'valid': results.get('valid', 0),
                'invalid': results.get('invalid', 0),
                'errors': results.get('errors', 0)
            },
            'details': results.get('details', [])
        }), 200
    
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/verify/ledger', methods=['GET'])
def audit_ledger():
    """Verify ledger integrity (tamper detection)"""
    try:
        ledger_path = os.path.join(DATA_DIR, 'ledger', 'ledger.json')
        if not os.path.exists(ledger_path):
            return jsonify({
                'status': 'success',
                'ledger_valid': True,
                'message': 'Ledger is empty (no entries yet)',
                'total_entries': 0,
                'chain_integrity': 'valid',
                'chain_root': None
            }), 200
        
        # Load raw JSON (don't use HashChain.from_list which throws on invalid)
        with open(ledger_path, 'r') as f:
            raw_ledger = json.load(f)
        
        if not raw_ledger or len(raw_ledger) == 0:
            return jsonify({
                'status': 'success',
                'ledger_valid': True,
                'message': 'Ledger is empty',
                'total_entries': 0,
                'chain_integrity': 'valid',
                'chain_root': None
            }), 200
        
        # Manually validate each entry's hash and chain links
        from ledger.ledger_entry import LedgerEntry
        errors = []
        
        for i, entry_data in enumerate(raw_ledger):
            # Recreate entry and check its hash
            try:
                entry = LedgerEntry.from_dict(entry_data)
                if not entry.verify_hash():
                    errors.append(
                        f"Entry #{entry.entry_id}: hash mismatch (data was modified)"
                    )
            except Exception as e:
                errors.append(f"Entry #{i+1}: corrupted ({str(e)})")
                continue
            
            # Check chain link
            if i == 0:
                if entry.previous_hash != '0' * 64:
                    errors.append(f"Entry #1: invalid genesis previous_hash")
            else:
                prev_hash = raw_ledger[i-1].get('entry_hash', '')
                if entry.previous_hash != prev_hash:
                    errors.append(
                        f"Entry #{entry.entry_id}: chain link broken (previous_hash mismatch)"
                    )
        
        valid = len(errors) == 0
        
        return jsonify({
            'status': 'success',
            'ledger_valid': valid,
            'message': 'Chain integrity verified — no tampering detected' if valid else f'TAMPERING DETECTED: {"; ".join(errors)}',
            'total_entries': len(raw_ledger),
            'chain_integrity': 'valid' if valid else 'invalid',
            'chain_root': raw_ledger[-1].get('entry_hash') if raw_ledger else None,
            'errors': errors
        }), 200
    
    except Exception as e:
        return jsonify({
            'status': 'success',
            'ledger_valid': False,
            'message': f'Ledger corrupted: {str(e)}',
            'total_entries': 0,
            'chain_integrity': 'invalid',
            'chain_root': None
        }), 200


# ============================================================================
# LEDGER ENDPOINTS
# ============================================================================

@app.route('/api/ledger/stats', methods=['GET'])
def ledger_stats():
    """Get ledger statistics"""
    try:
        ledger_path = os.path.join(DATA_DIR, 'ledger', 'ledger.json')
        if not os.path.exists(ledger_path):
            return jsonify({
                'status': 'success',
                'total_entries': 0,
                'total_bids': 0,
                'unique_bidders': 0,
                'bidders': [],
                'ledger_valid': True,
                'chain_root': None
            }), 200
        
        ledger = LedgerStorage.load_ledger(DATA_DIR)
        valid, _ = ledger.validate_chain()
        
        # Count unique bidders
        bidders = set(entry.bidder_id for entry in ledger.entries if getattr(entry, 'bidder_id', None))
        
        return jsonify({
            'status': 'success',
            'total_entries': len(ledger.entries),
            'total_bids': len(ledger.entries),
            'unique_bidders': len(bidders),
            'bidders': sorted(list(bidders)),
            'ledger_valid': valid,
            'chain_root': ledger.get_tail_hash() if len(ledger.entries) > 0 else None
        }), 200
    
    except Exception as e:
        return jsonify({
            'status': 'success',
            'total_entries': 0,
            'total_bids': 0,
            'unique_bidders': 0,
            'bidders': [],
            'ledger_valid': True,
            'chain_root': None
        }), 200


@app.route('/api/ledger/entries', methods=['GET'])
def get_ledger_entries():
    """Get all ledger entries"""
    try:
        ledger_path = os.path.join(DATA_DIR, 'ledger', 'ledger.json')
        if not os.path.exists(ledger_path):
            return jsonify({
                'status': 'success',
                'total_entries': 0,
                'entries': []
            }), 200
        
        ledger = LedgerStorage.load_ledger(DATA_DIR)
        
        entries = []
        for entry in ledger.entries:
            entries.append({
                'entry_id': entry.entry_id,
                'timestamp': entry.timestamp,
                'bid_id': entry.bid_id,
                'bidder': entry.bidder_id,
                'bid_hash': entry.bid_hash[:16] + '...' if entry.bid_hash else '',
                'entry_hash': entry.entry_hash[:16] + '...' if entry.entry_hash else ''
            })
        
        return jsonify({
            'status': 'success',
            'total_entries': len(entries),
            'entries': entries
        }), 200
    
    except Exception as e:
        return jsonify({
            'status': 'success',
            'total_entries': 0,
            'entries': []
        }), 200


# ============================================================================
# BID OPENING ENDPOINTS (After Deadline)
# ============================================================================

@app.route('/api/bids/open', methods=['POST'])
def open_bids():
    """Decrypt and open all bids after deadline"""
    try:
        data = request.get_json()
        
        if 'deadline' not in data:
            return jsonify({
                'status': 'error',
                'message': 'deadline parameter required'
            }), 400
            
        if 'shares' not in data or not isinstance(data['shares'], list):
            return jsonify({
                'status': 'error',
                'message': 'shares array required for decryption'
            }), 400
        
        deadline = int(data['deadline'])
        raw_shares = data['shares']
        
        # Open bids
        results = BidVerifier.open_bids_after_deadline(deadline, raw_shares, DATA_DIR)
        
        # Extract decrypted bid details
        decrypted_bids = []
        for detail in results.get('details', []):
            bid_info = {
                'bid_id': detail.get('bid_id'),
                'status': detail.get('status', 'UNKNOWN'),
                'bidder': detail.get('details', {}).get('bidder_id', 'N/A'),
                'amount': detail.get('details', {}).get('decrypted_amount', None),
                'signature_valid': detail.get('details', {}).get('signature_valid', False),
                'errors': detail.get('errors', [])
            }
            decrypted_bids.append(bid_info)
        
        # Determine winner (lowest bid in procurement, only if no errors)
        opened_bids = [b for b in decrypted_bids if b['amount'] is not None and not b['errors']]
        winner = min(opened_bids, key=lambda x: x['amount']) if opened_bids else None
        
        return jsonify({
            'status': 'success',
            'message': 'Bid opening complete',
            'deadline': deadline,
            'current_time': int(time.time()),
            'bids_processed': results.get('total_bids_processed', 0),
            'bids_opened': results.get('bids_opened', 0),
            'bids_failed': results.get('bids_failed', 0),
            'decrypted_bids': decrypted_bids,
            'winner': winner
        }), 200
    
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

# ============================================================================
# DEMO / TAMPER SIMULATION ENDPOINTS
# ============================================================================

@app.route('/api/demo/tamper', methods=['POST'])
def simulate_tamper():
    """Deliberately corrupt the last ledger entry to demo tamper detection"""
    try:
        ledger_path = os.path.join(DATA_DIR, 'ledger', 'ledger.json')
        if not os.path.exists(ledger_path):
            return jsonify({
                'status': 'error',
                'message': 'No ledger to tamper with. Submit some bids first.'
            }), 400
        
        with open(ledger_path, 'r') as f:
            ledger_data = json.load(f)
        
        if len(ledger_data) == 0:
            return jsonify({
                'status': 'error',
                'message': 'Ledger is empty. Submit some bids first.'
            }), 400
        
        # Tamper with the last entry — change the bidder_id
        last_entry = ledger_data[-1]
        original_bidder = last_entry.get('bidder_id', 'UNKNOWN')
        tampered_bidder = 'TAMPERED_CORP'
        last_entry['bidder_id'] = tampered_bidder
        
        # Write tampered ledger back
        with open(ledger_path, 'w') as f:
            json.dump(ledger_data, f, indent=2)
        
        return jsonify({
            'status': 'success',
            'message': f'Ledger TAMPERED! Entry #{last_entry.get("entry_id")} bidder changed from "{original_bidder}" to "{tampered_bidder}"',
            'tampered_entry': last_entry.get('entry_id'),
            'original_value': original_bidder,
            'tampered_value': tampered_bidder
        }), 200
    
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/demo/restore', methods=['POST'])
def restore_ledger():
    """Restore ledger by recalculating hashes (fix tamper)"""
    try:
        ledger_path = os.path.join(DATA_DIR, 'ledger', 'ledger.json')
        if not os.path.exists(ledger_path):
            return jsonify({
                'status': 'error',
                'message': 'No ledger found'
            }), 400
        
        with open(ledger_path, 'r') as f:
            ledger_data = json.load(f)
        
        if len(ledger_data) == 0:
            return jsonify({
                'status': 'success',
                'message': 'Ledger is empty, nothing to restore'
            }), 200
        
        # Recalculate all hashes from scratch
        from utils.crypto_utils import sha256_hex
        
        previous_hash = '0' * 64
        for entry in ledger_data:
            entry['previous_hash'] = previous_hash
            
            hash_input = json.dumps({
                'entry_id': entry['entry_id'],
                'timestamp': entry['timestamp'],
                'bid_id': entry['bid_id'],
                'bid_hash': entry['bid_hash'],
                'bidder_id': entry['bidder_id'],
                'previous_hash': entry['previous_hash']
            }, sort_keys=True, separators=(',', ':')).encode('utf-8')
            
            entry['entry_hash'] = sha256_hex(hash_input)
            previous_hash = entry['entry_hash']
        
        with open(ledger_path, 'w') as f:
            json.dump(ledger_data, f, indent=2)
        
        return jsonify({
            'status': 'success',
            'message': 'Ledger restored — all hashes recalculated'
        }), 200
    
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


# ============================================================================
# MANAGEMENT ENDPOINTS
# ============================================================================

@app.route('/api/bids/reset', methods=['POST'])
def reset_bids():
    """Reset all bids and ledger (management utility)"""
    try:
        import shutil
        
        # Clear bids directory
        bids_dir = os.path.join(DATA_DIR, 'bids')
        if os.path.exists(bids_dir):
            shutil.rmtree(bids_dir)
            os.makedirs(bids_dir)
        
        # Reset ledger
        ledger_path = os.path.join(DATA_DIR, 'ledger', 'ledger.json')
        if os.path.exists(ledger_path):
            with open(ledger_path, 'w') as f:
                json.dump([], f)
        
        return jsonify({
            'status': 'success',
            'message': 'All bids cleared and ledger reset'
        }), 200
    
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/keys/status', methods=['GET'])
def keys_status():
    """Check which keys and shares exist"""
    try:
        status = {
            'government_public_key': False,
            'shares': {},
            'bidders': {},
            'system_ready': False
        }
        
        # Check government public key
        gov_pub_path = os.path.join(DATA_DIR, 'keys/system/gov_public.json')
        status['government_public_key'] = os.path.exists(gov_pub_path)
        
        # Check shares
        shares_dir = os.path.join(DATA_DIR, 'keys/shares')
        if os.path.exists(shares_dir):
            for f in os.listdir(shares_dir):
                if f.endswith('.json'):
                    party = f.replace('.json', '')
                    status['shares'][party] = True
        
        # Check bidder keys
        bidders_dir = os.path.join(DATA_DIR, 'keys/bidders')
        if os.path.exists(bidders_dir):
            for d in os.listdir(bidders_dir):
                bidder_dir = os.path.join(bidders_dir, d)
                if os.path.isdir(bidder_dir):
                    has_pub = os.path.exists(os.path.join(bidder_dir, 'public.json'))
                    has_priv = os.path.exists(os.path.join(bidder_dir, 'private.json'))
                    status['bidders'][d] = {
                        'public_key': has_pub,
                        'private_key': has_priv
                    }
        
        # System is ready if gov key + at least 2 shares
        status['system_ready'] = (
            status['government_public_key'] and 
            len(status['shares']) >= 2
        )
        
        return jsonify({
            'status': 'success',
            **status
        }), 200
    
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


# ============================================================================
# UTILITY ENDPOINTS
# ============================================================================

@app.route('/api/time/current', methods=['GET'])
def current_time():
    """Get current server time and help with deadline calculations"""
    now = int(time.time())
    return jsonify({
        'current_time': now,
        'datetime': datetime.now().isoformat(),
        'deadline_examples': {
            '10_days_from_now': now + (10 * 24 * 60 * 60),
            '1_hour_from_now': now + (60 * 60),
            '1_day_from_now': now + (24 * 60 * 60),
            'past_deadline': now - 1
        }
    }), 200


@app.route('/api/export/ledger', methods=['GET'])
def export_ledger():
    """Export ledger as JSON"""
    try:
        ledger = LedgerStorage.load_ledger(DATA_DIR)
        return jsonify({
            'status': 'success',
            'ledger': ledger,
            'entry_count': len(ledger)
        }), 200
    
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


# ============================================================================
# ERROR HANDLERS
# ============================================================================

@app.route('/api', methods=['GET'])
def api_root():
    """API Root - list all endpoints"""
    return jsonify({
        'api': 'CSePS REST API v1.0',
        'description': 'Cryptographically Secure e-Procurement System',
        'endpoints': {
            'system': [
                'GET  /api/health',
                'POST /api/init',
                'GET  /api/config'
            ],
            'bidding': [
                'POST /api/bids/submit',
                'GET  /api/bids/list',
                'GET  /api/bids/get/<bid_id>'
            ],
            'verification': [
                'GET  /api/verify/signatures',
                'GET  /api/verify/ledger'
            ],
            'ledger': [
                'GET  /api/ledger/stats',
                'GET  /api/ledger/entries'
            ],
            'opening': [
                'POST /api/bids/open'
            ],
            'utility': [
                'GET  /api/time/current',
                'GET  /api/export/ledger'
            ]
        }
    }), 200


@app.errorhandler(404)
def not_found(error):
    return jsonify({
        'status': 'error',
        'message': 'Endpoint not found',
        'hint': 'Visit GET /api for list of endpoints'
    }), 404


@app.errorhandler(500)
def internal_error(error):
    return jsonify({
        'status': 'error',
        'message': 'Internal server error'
    }), 500


if __name__ == '__main__':
    print("""
    ╔══════════════════════════════════════════════════════════════════╗
    ║  CSePS REST API Server                                           ║
    ║  Cryptographically Secure e-Procurement System                   ║
    ╚══════════════════════════════════════════════════════════════════╝
    
    Starting server on: http://localhost:5050
    
    API Endpoints:
      - GET  http://localhost:5050/api                (list all endpoints)
      - GET  http://localhost:5050/api/health         (check system)
      - POST http://localhost:5050/api/init           (initialize system)
      - GET  http://localhost:5050/api/config         (view config)
    
    Documentation: See API_ENDPOINTS.md
    Frontend Example: See frontend/index.html
    
    Press CTRL+C to stop the server
    """)
    
    app.run(debug=True, host='localhost', port=5050)
