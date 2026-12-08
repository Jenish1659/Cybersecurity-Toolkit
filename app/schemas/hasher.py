"""File Hasher request schema."""

from typing import Optional
from pydantic import BaseModel


class TextHashRequest(BaseModel):
    text: str
    expected_hash: Optional[str] = None
