"""Custom exception classes for Cybersecurity Toolkit."""

from fastapi import HTTPException, status


class ToolkitException(Exception):
    """Base exception for all toolkit errors."""

    def __init__(self, message: str, status_code: int = status.HTTP_400_BAD_REQUEST):
        self.message = message
        self.status_code = status_code
        super().__init__(self.message)


class SSRFBlockedError(ToolkitException):
    """Raised when a target fails SSRF safety validation."""

    def __init__(self, message: str = "Target blocked by SSRF security policy."):
        super().__init__(message=message, status_code=status.HTTP_403_FORBIDDEN)


class RateLimitExceededError(HTTPException):
    """Raised when client exceeds the API rate limit."""

    def __init__(self, retry_after: int = 60):
        super().__init__(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please slow down.",
            headers={"Retry-After": str(retry_after)},
        )


class ResourceNotFoundError(ToolkitException):
    """Raised when a requested scan record or resource is not found."""

    def __init__(self, message: str = "Requested resource not found."):
        super().__init__(message=message, status_code=status.HTTP_404_NOT_FOUND)
