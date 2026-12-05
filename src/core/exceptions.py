"""Custom domain exceptions for explicit failure handling."""


class SafetyAuditError(Exception):
    """Base exception for the AI Voice Agent Safety framework."""


class TranscriptValidationError(SafetyAuditError):
    """Raised when an incoming transcript fails structural or field validation."""


class DuplicateCallError(SafetyAuditError):
    """Raised when a duplicate call_id is submitted in strict non-idempotent mode."""


class PolicyError(SafetyAuditError):
    """Raised when policy configuration loading or validation fails."""


class DetectorExecutionError(SafetyAuditError):
    """Raised when a safety detector encounters a runtime error."""


class DetectorTimeoutError(DetectorExecutionError):
    """Raised when a safety detector exceeds its configured execution timeout."""


class InvalidDetectorOutputError(DetectorExecutionError):
    """Raised when a detector returns malformed or schema-invalid output."""


class DatabaseOperationError(SafetyAuditError):
    """Raised when database persistence or retrieval fails unexpectedly."""
