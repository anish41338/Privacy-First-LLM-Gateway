"""
Pydantic models mirroring OpenAI's Chat Completions API.

These schemas ensure our proxy is a drop-in replacement —
any OpenAI-compatible client works without modification.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, Union

from pydantic import BaseModel, Field


# ---- Request Models ----


class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant", "tool", "function"]
    content: Optional[Union[str, List[Any]]] = None
    name: Optional[str] = None
    tool_calls: Optional[List[Any]] = None
    tool_call_id: Optional[str] = None


class ChatCompletionRequest(BaseModel):
    """Mirrors OpenAI's /v1/chat/completions request body."""

    model: str
    messages: List[ChatMessage]
    temperature: Optional[float] = None
    top_p: Optional[float] = None
    n: Optional[int] = None
    stream: Optional[bool] = False
    stop: Optional[Union[str, List[str]]] = None
    max_tokens: Optional[int] = None
    max_completion_tokens: Optional[int] = None
    presence_penalty: Optional[float] = None
    frequency_penalty: Optional[float] = None
    logit_bias: Optional[Dict[str, float]] = None
    user: Optional[str] = None

    # Pass-through any extra fields to the upstream provider
    model_config = {"extra": "allow"}


# ---- Response Models ----


class Usage(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


class ChoiceMessage(BaseModel):
    role: str = "assistant"
    content: Optional[str] = None
    tool_calls: Optional[List[Any]] = None


class Choice(BaseModel):
    index: int = 0
    message: ChoiceMessage
    finish_reason: Optional[str] = "stop"


class ChatCompletionResponse(BaseModel):
    """Mirrors OpenAI's /v1/chat/completions response body."""

    id: str = ""
    object: str = "chat.completion"
    created: int = 0
    model: str = ""
    choices: List[Choice] = []
    usage: Optional[Usage] = None


# ---- Gateway Metadata (added to response headers) ----


class GatewayMetadata(BaseModel):
    """Metadata about the privacy gateway's processing."""

    pii_entities_detected: int = 0
    pii_types_found: List[str] = []
    detection_time_ms: float = 0.0
    redaction_time_ms: float = 0.0
    active_detectors: List[str] = []
    vault_size: int = 0
