"""Minimal Microsoft Graph client wrapper."""

from __future__ import annotations

import logging

import httpx

from app.config import Settings


logger = logging.getLogger(__name__)


class GraphClientError(RuntimeError):
    """Raised when Graph access fails."""


class GraphClient:
    """A lightweight Graph client for message metadata and headers."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def is_configured(self) -> bool:
        return bool(self.settings.graph_access_token)

    def get_message(self, message_id: str) -> dict:
        """Fetch message metadata and internet headers."""
        if not self.settings.graph_access_token:
            raise GraphClientError("GRAPH_ACCESS_TOKEN is not configured.")

        url = (
            f"{self.settings.graph_base_url.rstrip('/')}/v1.0/me/messages/{message_id}"
            "?$select=id,subject,from,replyTo,bodyPreview,receivedDateTime,internetMessageHeaders"
        )
        headers = {
            "Authorization": f"Bearer {self.settings.graph_access_token}",
            "Accept": "application/json",
        }

        timeout = httpx.Timeout(self.settings.request_timeout_seconds)
        with httpx.Client(timeout=timeout) as client:
            response = client.get(url, headers=headers)
            try:
                response.raise_for_status()
            except httpx.HTTPStatusError as exc:
                logger.error("Graph request failed: %s", exc.response.text)
                raise GraphClientError("Failed to retrieve message from Graph.") from exc
        return response.json()
