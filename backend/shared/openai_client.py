"""Azure OpenAI / AI Foundry SDK wrappers."""
from __future__ import annotations

import json
import logging
from typing import Any

from azure.ai.projects import AIProjectClient
from azure.identity import DefaultAzureCredential
from openai import AzureOpenAI

from .config import settings

logger = logging.getLogger(__name__)


class OpenAIClient:
    """Wrapper for Azure OpenAI chat completions and embeddings."""

    def __init__(self) -> None:
        self._client = AzureOpenAI(
            azure_endpoint=settings.azure_openai_endpoint,
            api_key=settings.azure_openai_key or None,
            api_version=settings.azure_openai_api_version,
        )
        self._deployment = settings.azure_openai_deployment_gpt4o
        self._embedding_deployment = settings.azure_openai_deployment_embedding

    def chat(
        self,
        system_prompt: str,
        user_message: str,
        temperature: float = 0.0,
        response_format: dict[str, str] | None = None,
    ) -> str:
        """Send a chat completion and return the raw response string."""
        # TODO: S2-B1 — add JSON schema validation of structured output
        kwargs: dict[str, Any] = {}
        if response_format:
            kwargs["response_format"] = response_format

        response = self._client.chat.completions.create(
            model=self._deployment,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_message},
            ],
            temperature=temperature,
            **kwargs,
        )
        if not response.choices:
            logger.error("Azure OpenAI returned no choices: %r", response)
            raise RuntimeError("Azure OpenAI chat completion returned no choices")
        return response.choices[0].message.content or ""

    def embed(self, text: str) -> list[float]:
        """Generate a vector embedding for the given text."""
        response = self._client.embeddings.create(
            model=self._embedding_deployment,
            input=text,
        )
        if not response.data:
            logger.error("Embeddings API returned no data for deployment %r", self._embedding_deployment)
            raise RuntimeError(f"Embeddings API returned no data for deployment {self._embedding_deployment!r}")
        return response.data[0].embedding


class FoundryAgentClient:
    """Thin wrapper for invoking AI Foundry agents via the Azure AI Projects SDK."""

    def __init__(self) -> None:
        # AI_FOUNDRY_PROJECT_CONNECTION_STRING format:
        # <endpoint>;<subscription_id>;<resource_group>;<project_name>
        # The 2.x SDK constructor takes a URL endpoint only, so extract the first segment.
        endpoint = settings.ai_foundry_project_connection_string.split(";", 1)[0]
        self._client = AIProjectClient(
            endpoint=endpoint,
            credential=DefaultAzureCredential(),
        )

    def invoke_agent(self, agent_id: str, messages: list[dict[str, Any]]) -> dict[str, Any]:
        """Invoke an AI Foundry agent via the Responses API and return the response.

        agent_id is the agent name as registered in the Foundry project.
        Uses the 2.x SDK pattern: get_openai_client() → responses.create() with agent_reference.
        """
        input_items = [
            {
                "type": "message",
                "role": msg["role"],
                "content": msg["content"] if isinstance(msg["content"], str) else json.dumps(msg["content"]),
            }
            for msg in messages
        ]
        logger.debug("Invoking agent %s with %d message(s)", agent_id, len(input_items))
        with self._client.get_openai_client() as openai_client:
            response = openai_client.responses.create(
                model=agent_id,  # Foundry routes via agent_reference; satisfies SDK type requirement
                input=input_items,
                extra_body={"agent_reference": {"name": agent_id, "type": "agent_reference"}},
            )
        raw = response.output_text or ""
        return {"content": raw, "response_id": response.id}
