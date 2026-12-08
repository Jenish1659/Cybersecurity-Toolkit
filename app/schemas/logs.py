"""Log Analyzer request schema."""

from pydantic import BaseModel


class TextLogRequest(BaseModel):
    log_text: str
    source_name: str = "manual_input.log"
