"""PHANTOM exception hierarchy."""


class PhantomError(Exception):
    """Base exception for all PHANTOM errors."""


class ScopeError(PhantomError):
    """Raised when a target IP is outside the authorized CIDR scope."""


class SafetyViolationError(PhantomError):
    """Raised when a generated sequence cannot be safely sanitized."""


class SchemaVersionError(PhantomError):
    """Raised when artasf findings.json schema version is incompatible."""


class RoEError(PhantomError):
    """Raised when Rules of Engagement hash is missing or expired."""


class SequenceDuplicateError(PhantomError):
    """Raised when a generated sequence hash matches a previous run."""


class LLMGenerationError(PhantomError):
    """Raised when LLM fails to produce a valid BehaviourSequence after retries."""


class WazuhConnectionError(PhantomError):
    """Raised when the Wazuh REST API is unreachable."""
