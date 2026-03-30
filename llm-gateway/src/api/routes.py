"""
API routes for the Privacy-First LLM Gateway.

The main endpoint mirrors OpenAI's /v1/chat/completions — clients just
change their base_url and the gateway handles PII transparently.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Dict

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from src.api.schemas import (
    ChatCompletionRequest,
    ChatCompletionResponse,
    GatewayMetadata,
)
from src.middleware.interceptor import PIIInterceptor
from src.utils.config import LLMProvider, get_settings

logger = logging.getLogger(__name__)

router = APIRouter()


def get_interceptor(request: Request) -> PIIInterceptor:
    """Retrieve the interceptor from app state (set during lifespan)."""
    return request.app.state.interceptor


@router.post("/v1/chat/completions")
async def chat_completions(
    body: ChatCompletionRequest,
    interceptor: PIIInterceptor = Depends(get_interceptor),
):
    """
    Drop-in replacement for OpenAI's /v1/chat/completions.

    Flow:
      1. Intercept request → detect & redact PII in messages
      2. Forward sanitized request to upstream LLM provider
      3. Intercept response → reconstruct PII in completion
      4. Return response to client with gateway metadata in headers
    """
    settings = get_settings()

    # --- Step 1: Sanitize messages ---
    messages_dicts = [m.model_dump(exclude_none=True) for m in body.messages]
    sanitized_messages, interception_results = await interceptor.process_messages(
        messages_dicts
    )

    total_entities = sum(len(r.entities_found) for r in interception_results)
    total_detect_ms = sum(r.detection_time_ms for r in interception_results)
    total_redact_ms = sum(r.redaction_time_ms for r in interception_results)

    logger.info(
        "Request sanitized: %d entities redacted across %d messages (%.1fms)",
        total_entities,
        len(interception_results),
        total_detect_ms + total_redact_ms,
    )

    # --- Step 2: Build upstream request ---
    upstream_url, upstream_headers = _build_upstream_config(settings, body.model)

    upstream_body = body.model_dump(exclude_none=True)
    upstream_body["messages"] = sanitized_messages

    # --- Step 3: Forward to LLM ---
    if body.stream:
        return await _handle_streaming(
            upstream_url, upstream_headers, upstream_body, interceptor
        )

    return await _handle_non_streaming(
        upstream_url,
        upstream_headers,
        upstream_body,
        interceptor,
        total_entities,
        total_detect_ms,
        total_redact_ms,
    )


@router.get("/v1/health")
async def health_check(request: Request):
    """Health check endpoint with gateway status."""
    interceptor: PIIInterceptor = request.app.state.interceptor
    return {
        "status": "healthy",
        "active_detectors": interceptor._detector.active_detectors,
        "vault_size": interceptor._vault.size,
    }


# ---- Internal helpers ----


def _build_upstream_config(
    settings, model: str
) -> tuple[str, Dict[str, str]]:
    """Determine upstream URL and auth headers based on provider/model."""
    # Auto-detect provider from model name
    if model.startswith("claude") or model.startswith("anthropic"):
        provider = LLMProvider.ANTHROPIC
    else:
        provider = settings.default_provider

    if provider == LLMProvider.OPENAI:
        return (
            f"{settings.openai_base_url}/chat/completions",
            {
                "Authorization": f"Bearer {settings.openai_api_key}",
                "Content-Type": "application/json",
            },
        )
    elif provider == LLMProvider.ANTHROPIC:
        return (
            f"{settings.anthropic_base_url}/messages",
            {
                "x-api-key": settings.anthropic_api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
            },
        )
    else:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported provider: {provider}",
        )


async def _handle_non_streaming(
    upstream_url: str,
    upstream_headers: Dict[str, str],
    upstream_body: Dict[str, Any],
    interceptor: PIIInterceptor,
    total_entities: int,
    total_detect_ms: float,
    total_redact_ms: float,
) -> JSONResponse:
    """Forward non-streaming request and reconstruct PII in response."""
    async with httpx.AsyncClient(timeout=120.0) as client:
        try:
            response = await client.post(
                upstream_url,
                headers=upstream_headers,
                json=upstream_body,
            )
            response.raise_for_status()
        except httpx.HTTPStatusError as e:
            raise HTTPException(
                status_code=e.response.status_code,
                detail=f"Upstream LLM error: {e.response.text}",
            )
        except httpx.RequestError as e:
            raise HTTPException(
                status_code=502,
                detail=f"Failed to reach upstream LLM: {str(e)}",
            )

    response_data = response.json()

    # Reconstruct PII in response content
    if "choices" in response_data:
        for choice in response_data["choices"]:
            message = choice.get("message", {})
            content = message.get("content", "")
            if content:
                message["content"] = await interceptor.reconstruct(content)

    # Add gateway metadata as custom headers
    metadata = GatewayMetadata(
        pii_entities_detected=total_entities,
        detection_time_ms=total_detect_ms,
        redaction_time_ms=total_redact_ms,
    )

    return JSONResponse(
        content=response_data,
        headers={
            "X-Gateway-PII-Detected": str(metadata.pii_entities_detected),
            "X-Gateway-Detection-Ms": f"{metadata.detection_time_ms:.1f}",
            "X-Gateway-Redaction-Ms": f"{metadata.redaction_time_ms:.1f}",
        },
    )


async def _handle_streaming(
    upstream_url: str,
    upstream_headers: Dict[str, str],
    upstream_body: Dict[str, Any],
    interceptor: PIIInterceptor,
) -> StreamingResponse:
    """
    Forward streaming request and reconstruct PII in SSE chunks.

    TODO: Phase 3 — full sentence-level buffering implementation.
    Current: simple pass-through with token reconstruction.
    """

    async def stream_generator():
        async with httpx.AsyncClient(timeout=120.0) as client:
            async with client.stream(
                "POST",
                upstream_url,
                headers=upstream_headers,
                json=upstream_body,
            ) as response:
                async for line in response.aiter_lines():
                    if line.startswith("data: "):
                        data = line[6:]
                        if data == "[DONE]":
                            yield f"data: [DONE]\n\n"
                            break
                        try:
                            chunk = json.loads(data)
                            # Reconstruct PII in delta content
                            for choice in chunk.get("choices", []):
                                delta = choice.get("delta", {})
                                content = delta.get("content", "")
                                if content:
                                    delta["content"] = (
                                        await interceptor.reconstruct(content)
                                    )
                            yield f"data: {json.dumps(chunk)}\n\n"
                        except json.JSONDecodeError:
                            yield f"data: {data}\n\n"

    return StreamingResponse(
        stream_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
        },
    )
