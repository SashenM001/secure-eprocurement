# CSePS — Cryptographically Secure e-Procurement System

A production-grade **cryptographic secure e-procurement system** implementing advanced security protocols for government procurement. Built with **ECDSA**, **ECIES**, **Shamir Secret Sharing**, and **hash-chain ledger** integrity verification.

## 🎯 Key Features

- **End-to-End Encrypted Bidding**: Bids encrypted with ECIES (Elliptic Curve Integrated Encryption Scheme)
- **Digital Signatures**: ECDSA P-256 signatures for bid authentication and non-repudiation
- **Threshold Decryption**: Shamir Secret Sharing (2-of-3) for secure key reconstruction
- **Immutable Ledger**: SHA-256 hash chain for tamper detection and audit trails
- **Non-Custodial Model**: System never holds unencrypted bid data or private keys
- **REST API**: Flask-based REST API with CORS support for seamless integration
- **Interactive Dashboard**: Modern web frontend for bid submission and verification

## 🔐 Security Properties

✅ **Confidentiality**: Bids encrypted with ECIES; only threshold decryption can reveal contents  
✅ **Authenticity**: ECDSA signatures verify bidder identity and prevent bid tampering  
✅ **Integrity**: SHA-256 hash chain detects any ledger modifications  
✅ **Availability**: Distributed threshold shares ensure decryption resilience  
✅ **Non-Repudiation**: Signatures prove bidder commitment to submitted bids  

## 📋 Architecture

```
CSePS System
├── Backend (Flask REST API)
│   ├── Bidding Module (Encryption & Signing)
│   ├── Key Management (ECDSA P-256)
│   ├── Verification Module (Signatures & Decryption)
│   ├── Ledger System (Hash Chain)
│   └── Storage Layer (JSON File System)
└── Frontend (HTML/CSS/JavaScript SPA)
    ├── Dashboard (System Status & Config)
    ├── Bid Submission (Encrypt & Sign)
    ├── Bid Explorer (View All Bids)
    ├── Verification (Signature Audit)
    └── Ledger Viewer (Integrity Audit)
```

## 🚀 Quick Start

### Prerequisites
- Python 3.8+
- pip package manager

### Installation

```bash
# Clone the repository
git clone https://github.com/SASHENM001/secure-eprocurement.git
cd secure-eprocurement

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### Running the System

**1. Start the Backend API Server (Port 5050)**
```bash
cd cseps
python cseps_api.py
```

**2. Start the Frontend (Port 3000) in another terminal**
```bash
cd cseps
python -m http.server 3000
```

**3. Access the System**
- Frontend Dashboard: **http://localhost:3000**
- API Documentation: **http://localhost:5050/api**
- Health Check: **http://localhost:5050/api/health**

## 📖 API Endpoints

### System Management
```
GET  /api/health           # System health status
POST /api/init             # Initialize system (generate keys)
GET  /api/config           # View cryptographic configuration
```

### Bidding Operations
```
POST /api/bids/submit      # Submit encrypted & signed bid
GET  /api/bids/all         # Retrieve all submitted bids
GET  /api/bids/<bid_id>    # Get specific bid details
```

### Verification
```
POST /api/verify/signature # Verify signature on a bid
POST /api/verify/ledger    # Audit ledger integrity
```

### Threshold Decryption
```
POST /api/decrypt/threshold # Decrypt bids using Shamir shares
GET  /api/keys/status       # View key and share status
```

### Ledger
```
GET  /api/ledger/entries    # Get all ledger entries
GET  /api/ledger/stats      # Ledger statistics
```

## 🏗️ System Components

### 1. **Bidding Module** (`cseps/bidding/`)
- `bid_model.py` - Bid data structure and serialization
- `bid_encryptor.py` - ECIES encryption for bid confidentiality
- `bid_signer.py` - ECDSA signing for authentication
- `bid_submission.py` - Bid submission workflow

### 2. **Key Management** (`cseps/key_mgmt/`)
- `key_generator.py` - Generate ECDSA P-256 keypairs
- `threshold_manager.py` - Shamir Secret Sharing (2-of-3)
- `key_storage.py` - Secure key persistence

### 3. **Verification** (`cseps/verification/`)
- `signature_verifier.py` - Validate ECDSA signatures
- `bid_verifier.py` - Complete bid authentication workflow
- `threshold_decryptor.py` - Reconstruct keys from Shamir shares

### 4. **Ledger System** (`cseps/ledger/`)
- `ledger_entry.py` - Immutable ledger entry structure
- `hash_chain.py` - SHA-256 hash chain for integrity
- `ledger_storage.py` - Persistent ledger storage

### 5. **Utilities** (`cseps/utils/`)
- `crypto_utils.py` - Cryptographic helper functions
- `exceptions.py` - Custom exceptions
- `json_encoder.py` - JSON serialization for cryptographic objects

## 📊 Example Workflow

```
1. System Initialization
   └─> Generate government ECDSA keypair
   └─> Create Shamir (2,3) threshold shares
   └─> Initialize empty ledger

2. Bidder Submits Bid
   ├─> Create bid (amount, description)
   ├─> Encrypt with ECIES (government public key)
   ├─> Sign with ECDSA (bidder private key)
   ├─> Submit to ledger
   └─> Receive bid ID & confirmation

3. Verification & Audit
   ├─> Verify signature (proves bidder authenticity)
   ├─> Audit ledger (hash chain integrity)
   └─> Report findings

4. Bid Opening (Threshold Decryption)
   ├─> Collect 2-of-3 Shamir shares from stakeholders
   ├─> Reconstruct government private key
   ├─> Decrypt bids
   └─> Reveal bid amounts (after deadline)
```

## 🔬 Testing

Run individual test suites:
```bash
cd cseps
python test_full_workflow.py        # End-to-end workflow
python test_security_properties.py  # Security validation
python test_ledger_encryption.py    # Encryption & ledger
python test_crypto_modules.py       # Cryptographic primitives
```

## 📁 Project Structure

```
secure-eprocurement/
├── cseps/
│   ├── cseps_api.py              # Flask REST API server
│   ├── cseps.py                  # Main system controller
│   ├── requirements.txt           # Python dependencies
│   ├── frontend/
│   │   ├── index.html            # Dashboard UI
│   │   ├── app.js                # Frontend controller
│   │   └── styles.css            # Styling
│   ├── bidding/                  # Bid encryption & signing
│   ├── key_mgmt/                 # Key generation & Shamir sharing
│   ├── verification/             # Signature & ledger verification
│   ├── ledger/                   # Immutable hash-chain ledger
│   ├── storage/                  # File-based persistence
│   └── utils/                    # Cryptographic utilities
├── requirements.txt              # All dependencies
├── .gitignore
└── README.md
```

## 🛡️ Security Considerations

### Implemented
- ✅ ECDSA P-256 for signatures (NIST standard)
- ✅ ECIES for asymmetric encryption
- ✅ Shamir Secret Sharing (2-of-3) threshold scheme
- ✅ SHA-256 hash chain for integrity
- ✅ No private keys stored unencrypted
- ✅ Non-custodial architecture

### Not Included (Production Hardening)
- ⚠️ HTTPS/TLS (use reverse proxy like Nginx in production)
- ⚠️ Authentication/Authorization (add OAuth2/JWT)
- ⚠️ Rate limiting (implement via API gateway)
- ⚠️ Encrypted storage (use encrypted filesystems)
- ⚠️ Audit logging (implement comprehensive logging)

## 💡 Use Cases

1. **Government Procurement**: Secure competitive bidding with encryption
2. **Sealed-Bid Auctions**: Confidential bid submission with threshold opening
3. **Financial Tenders**: Non-repudiation and integrity for financial commitments
4. **Academic Exercises**: Teaching cryptographic systems and protocols
5. **Compliance Demonstrations**: Auditable, tamper-proof bidding trails

## 📚 Cryptography Stack

| Component | Algorithm | Implementation |
|-----------|-----------|-----------------|
| **Signatures** | ECDSA P-256 | `cryptography` library |
| **Encryption** | ECIES | Custom implementation |
| **Secret Sharing** | Shamir (2,3) | Polynomial interpolation |
| **Hashing** | SHA-256 | `hashlib` |
| **Random Numbers** | OS entropy | `os.urandom()` |

## 🤝 Contributing

This is a demonstration project. Contributions are welcome for:
- Production hardening
- Additional test cases
- Documentation improvements
- Security audits

## 📝 License

MIT License - See LICENSE file for details

## 👤 Author

Created for Cybersecurity Engineering - Government e-Procurement System

---

**⚠️ Disclaimer**: This is an educational/demonstration system. Do not use in production without extensive security auditing and hardening. Cryptographic protocols should be reviewed by security experts before deployment in critical systems.

For questions or issues, please open a GitHub issue or contact the maintainer.
