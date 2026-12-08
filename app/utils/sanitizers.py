"""Output and input sanitization helpers."""

import re


def sanitize_filename(filename: str) -> str:
    """Strips path traversal and unsafe characters from a filename."""
    if not filename:
        return "unnamed_file"
    base = filename.replace("\\", "/").split("/")[-1]
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", base)
    return cleaned or "unnamed_file"


def truncate_text(text: str, max_length: int = 200) -> str:
    """Safely truncates text to max_length with ellipsis."""
    if not text or len(text) <= max_length:
        return text
    return text[: max_length - 3] + "..."
