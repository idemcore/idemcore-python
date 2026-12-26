# SPDX-License-Identifier: Apache-2.0
"""Result types. Every result keeps the full JSON body in ``raw``."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Union

from typing import Literal, TypedDict

Role = Literal["system", "user", "assistant"]
Privacy = Literal["hash_only", "full"]


class TextContentPart(TypedDict):
    """A text part of an OpenAI-style multimodal message."""
    type: Literal["text"]
    text: str


class ImageURL(TypedDict, total=False):
    """``url`` is required: an https URL or a data: URL (for example ``data:image/png;base64,...``)."""
    url: str
    detail: str


class ImageURLContentPart(TypedDict):
    """An image part of an OpenAI-style multimodal message."""
    type: Literal["image_url"]
    image_url: ImageURL


ContentPart = Union[TextContentPart, ImageURLContentPart]
#: Message content: plain text, or a list of text and image parts (vision and OCR models).
MessageContent = Union[str, Sequence[ContentPart]]


class Message(TypedDict):
    role: Role
    content: MessageContent


class Usage(TypedDict, total=False):
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int


@dataclass
class ChatResult:
    """A chat completion with its signed receipt.

    ``salt`` (hash_only receipts only) is the base64url salt the prompt/output
    commitments were made with. Anyone who holds it and the text can check the
    commitments, so store it like the conversation itself.
    """
    text: str
    receipt_id: str
    receipt: Dict[str, Any]
    id: str
    model: str
    finish_reason: Optional[str]
    usage: Usage
    privacy: str
    salt: Optional[str] = None
    output_token_ids: Optional[List[int]] = None
    messages: List[Message] = field(default_factory=list)
    rate_limit: Dict[str, str] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class StreamChunk:
    """One ``chat.completion.chunk`` event. ``delta`` is the new text (may be empty)."""
    delta: str
    finish_reason: Optional[str]
    raw: Dict[str, Any]


@dataclass
class ReceiptLog:
    receipt_id: str
    receipt: Dict[str, Any]
    log_format: str
    log_text: Optional[str]
    raw: Dict[str, Any] = field(default_factory=dict)
