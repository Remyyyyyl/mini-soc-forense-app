class MinisocError(Exception):
    """Base error for the application."""


class NotFoundError(MinisocError):
    """Requested resource does not exist."""


class ConflictError(MinisocError):
    """Resource already exists or operation conflicts with current state."""


class ValidationError(MinisocError):
    """Input or precondition failed validation."""


class AuthError(MinisocError):
    """Authentication or authorization failure."""


class IntegrityError(MinisocError):
    """Evidence or ledger integrity check failed."""


class AIServiceError(MinisocError):
    """Local AI provider unavailable or returned unusable output."""
