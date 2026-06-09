"""Azure OpenAI wrapper for JSON-centric chat completions."""

from __future__ import annotations

import base64
import json
import logging
import time
from pathlib import Path
from typing import Any

import httpx

from app.config import Settings


logger = logging.getLogger(__name__)


class AzureOpenAIError(RuntimeError):
    """Raised when Azure OpenAI cannot complete the request."""


class AzureOpenAIClient:
    """Thin wrapper over Azure OpenAI REST endpoints."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def is_configured(self) -> bool:
        return bool(
            self.settings.azure_openai_endpoint
            and self.settings.azure_openai_api_key
            and self.settings.azure_openai_chat_deployment
        )

    def chat_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        deployment: str | None = None,
        json_schema_name: str | None = None,
        json_schema: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Request a structured JSON response from a text model."""
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        return self._chat(messages, deployment=deployment, json_schema_name=json_schema_name, json_schema=json_schema)

    def chat_json_with_image(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        image_path: str,
        deployment: str | None = None,
        json_schema_name: str | None = None,
        json_schema: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Request a structured JSON response from a vision-capable model."""
        encoded_image = base64.b64encode(Path(image_path).read_bytes()).decode("utf-8")
        image_url = f"data:image/png;base64,{encoded_image}"
        messages = [
            {"role": "system", "content": system_prompt},
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": user_prompt},
                    {"type": "image_url", "image_url": {"url": image_url}},
                ],
            },
        ]
        return self._chat(messages, deployment=deployment, json_schema_name=json_schema_name, json_schema=json_schema)

    def _chat(
        self,
        messages: list[dict[str, Any]],
        *,
        deployment: str | None = None,
        json_schema_name: str | None = None,
        json_schema: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not self.is_configured():
            raise AzureOpenAIError("Azure OpenAI is not configured.")

        selected_deployment = deployment or self.settings.azure_openai_chat_deployment
        url = (
            f"{self.settings.azure_openai_endpoint.rstrip('/')}/openai/deployments/"
            f"{selected_deployment}/chat/completions"
            f"?api-version={self.settings.azure_openai_api_version}"
        )
        headers = {
            "Content-Type": "application/json",
            "api-key": self.settings.azure_openai_api_key,
        }
        payload: dict[str, Any] = {
            "messages": messages,
            "temperature": 0,
            "response_format": {"type": "json_object"},
        }
        if json_schema_name and json_schema:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": json_schema_name,
                    "strict": True,
                    "schema": json_schema,
                },
            }

        timeout = httpx.Timeout(self.settings.request_timeout_seconds)
        with httpx.Client(timeout=timeout) as client:
            for attempt in range(1, 4):
                try:
                    response = client.post(url, headers=headers, json=payload)
                    response.raise_for_status()
                    data = response.json()
                    return self._parse_response_content(data)
                except (httpx.HTTPError, json.JSONDecodeError, KeyError) as exc:
                    logger.warning("Azure OpenAI attempt %s failed: %s", attempt, exc)
                    if attempt == 3:
                        raise AzureOpenAIError("Azure OpenAI request failed.") from exc
                    time.sleep(0.5 * attempt)
        raise AzureOpenAIError("Azure OpenAI request failed unexpectedly.")

    @staticmethod
    def _parse_response_content(data: dict[str, Any]) -> dict[str, Any]:
        choice = data["choices"][0]["message"]["content"]
        if isinstance(choice, list):
            text = "".join(part.get("text", "") for part in choice if isinstance(part, dict))
        else:
            text = str(choice)
        cleaned = text.strip().removeprefix("```json").removesuffix("```").strip()
        return json.loads(cleaned)
