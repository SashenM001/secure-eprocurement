"""
CSePS Custom Exception Types

Hierarchical exception structure for cryptographic, storage, and ledger operations.
"""


class CSePS_Error(Exception):
    """Base exception for all CSePS operations."""
    pass


# ============================================================================
# CRYPTOGRAPHY ERRORS
# ============================================================================

class CryptographyError(CSePS_Error):
    """Base exception for cryptographic operations."""
    pass


class KeyGenerationError(CryptographyError):
    """Raised when ECDSA key generation fails."""
    pass


class EncryptionError(CryptographyError):
    """Raised when ECIES encryption fails."""
    pass


class DecryptionError(CryptographyError):
    """Raised when ECIES decryption fails."""
    pass


class SignatureError(CryptographyError):
    """Raised when ECDSA signing fails."""
    pass


class SignatureVerificationError(CryptographyError):
    """Raised when ECDSA signature verification fails."""
    pass


class ThresholdError(CryptographyError):
    """Raised when Shamir secret sharing operations fail."""
    pass


class KeyReconstructionError(ThresholdError):
    """Raised when Shamir key reconstruction fails."""
    pass


class InsufficientSharesError(ThresholdError):
    """Raised when insufficient Shamir shares provided for reconstruction."""
    pass


# ============================================================================
# STORAGE ERRORS
# ============================================================================

class StorageError(CSePS_Error):
    """Base exception for storage operations."""
    pass


class FileNotFoundError(StorageError):
    """Raised when required file is missing."""
    pass


class CorruptedDataError(StorageError):
    """Raised when stored data is corrupted or malformed."""
    pass


class FilePermissionError(StorageError):
    """Raised when file permissions prevent operation."""
    pass


class FileWriteError(StorageError):
    """Raised when file write operation fails."""
    pass


# ============================================================================
# LEDGER ERRORS
# ============================================================================

class LedgerError(CSePS_Error):
    """Base exception for ledger operations."""
    pass


class InvalidHashChainError(LedgerError):
    """Raised when hash chain integrity is violated."""
    pass


class LedgerCorruptedError(LedgerError):
    """Raised when ledger structure is corrupted."""
    pass


class BidNotInLedgerError(LedgerError):
    """Raised when bid entry is not found in ledger."""
    pass


class DuplicateBidError(LedgerError):
    """Raised when attempting to log duplicate bid ID."""
    pass


# ============================================================================
# DEADLINE ERRORS
# ============================================================================

class DeadlineError(CSePS_Error):
    """Base exception for deadline-related operations."""
    pass


class DeadlineNotPassedError(DeadlineError):
    """Raised when attempting to decrypt bid before deadline."""
    pass


class DeadlineParsingError(DeadlineError):
    """Raised when deadline timestamp cannot be parsed."""
    pass


class InvalidDeadlineError(DeadlineError):
    """Raised when deadline is invalid (e.g., in the past)."""
    pass


# ============================================================================
# VALIDATION ERRORS
# ============================================================================

class ValidationError(CSePS_Error):
    """Base exception for data validation failures."""
    pass


class InvalidBidError(ValidationError):
    """Raised when bid data is invalid."""
    pass


class InvalidSignatureError(ValidationError):
    """Raised when signature format/content is invalid."""
    pass


class InvalidEncryptionError(ValidationError):
    """Raised when encrypted bid format is invalid."""
    pass


class MissingSharesError(ValidationError):
    """Raised when required Shamir shares are missing."""
    pass


class InvalidKeyError(ValidationError):
    """Raised when key format or content is invalid."""
    pass


class InvalidBidIDError(ValidationError):
    """Raised when bid ID is malformed."""
    pass


class InvalidBidderIDError(ValidationError):
    """Raised when bidder ID is invalid."""
    pass


# ============================================================================
# CONFIGURATION ERRORS
# ============================================================================

class ConfigurationError(CSePS_Error):
    """Base exception for configuration problems."""
    pass


class MissingConfigError(ConfigurationError):
    """Raised when required configuration is missing."""
    pass


class InvalidConfigError(ConfigurationError):
    """Raised when configuration values are invalid."""
    pass
