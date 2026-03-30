"""
FastAPI application entrypoint for the Privacy-First LLM Gateway.

Handles application lifecycle: initializing detectors, creating the
ensemble, and wiring up the interceptor pipeline.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from src.api.routes import router
from src.core.detectors.ensemble import EnsembleDetector
from src.core.detectors.presidio import PresidioDetector
from src.core.detectors.regex import RegexDetector
from src.core.detectors.spacy_ner import SpacyDetector
from src.core.detectors.transformer import TransformerDetector
from src.core.vault.token_vault import TokenVault
from src.middleware.interceptor import PIIInterceptor
from src.utils.config import get_settings

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan manager.

    Startup:
      1. Initialize all available PII detectors
      2. Create ensemble from available detectors
      3. Create token vault and interceptor
      4. Store in app.state for dependency injection

    Shutdown:
      1. Cleanup detector resources
      2. Flush audit logs
    """
    settings = get_settings()
    logger.info("Starting Privacy-First LLM Gateway...")

    # --- Initialize detectors ---
    detectors = [
        RegexDetector(),
        SpacyDetector(),
        PresidioDetector(),
        TransformerDetector(),
    ]

    # Create ensemble with all available detectors
    ensemble = EnsembleDetector(
        detectors=detectors,
        method=settings.ensemble_method,
        confidence_threshold=settings.default_confidence_threshold,
    )
    await ensemble.initialize()

    logger.info(
        "Ensemble initialized with detectors: %s",
        ensemble.active_detectors,
    )

    # --- Create vault and interceptor ---
    vault = TokenVault(ttl_seconds=settings.token_ttl_seconds)
    interceptor = PIIInterceptor(detector=ensemble, vault=vault)

    # Store in app state for dependency injection in routes
    app.state.ensemble = ensemble
    app.state.vault = vault
    app.state.interceptor = interceptor

    logger.info(
        "Gateway ready on %s:%d — forwarding to %s",
        settings.gateway_host,
        settings.gateway_port,
        settings.default_provider.value,
    )

    yield  # Application is running

    # --- Shutdown ---
    logger.info("Shutting down gateway...")
    await ensemble.shutdown()
    logger.info("Gateway shutdown complete.")


def create_app() -> FastAPI:
    """Factory function to create the FastAPI application."""

    app = FastAPI(
        title="Privacy-First LLM Gateway",
        description=(
            "An intelligent proxy that detects and redacts PII in LLM API calls "
            "using an ensemble of detection strategies."
        ),
        version="0.1.0",
        lifespan=lifespan,
    )

    # CORS — allow all origins for development
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Mount routes
    app.include_router(router)

    return app


# Application instance
app = create_app()
