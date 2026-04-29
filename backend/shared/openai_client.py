"""Azure OpenAI / AI Foundry SDK wrappers."""
from __future__ import annotations

import json
import logging
from typing import Any

import httpx
from azure.ai.projects import AIProjectClient
from azure.identity import DefaultAzureCredential
from openai import AzureOpenAI

from .config import settings

logger = logging.getLogger(__name__)


class OpenAIClient:
    """Wrapper for Azure OpenAI chat completions and embeddings."""

    def __init__(self) -> None:
        # Explicit connect + read timeouts prevent Azure Functions from hanging
        # past the host's 5-minute function timeout when OpenAI stalls mid-stream.
        _timeout = httpx.Timeout(connect=10.0, read=120.0, write=10.0, pool=5.0)
        self._client = AzureOpenAI(
            azure_endpoint=settings.azure_openai_endpoint,
            api_key=settings.azure_openai_key or None,
            api_version=settings.azure_openai_api_version,
            http_client=httpx.Client(timeout=_timeout),
        )
        self._deployment = settings.azure_openai_deployment_gpt4o
        self._embedding_deployment = settings.azure_openai_deployment_embedding

    def chat(
        self,
        system_prompt: str,
        user_message: str,
        temperature: float = 0.0,
        response_format: dict[str, str] | None = None,
        few_shot_messages: list[dict[str, str]] | None = None,
    ) -> str:
        """Send a chat completion and return the raw response string.

        few_shot_messages, if provided, are inserted between the system prompt and
        the final user_message as alternating user/assistant turns (few-shot examples).
        """
        kwargs: dict[str, Any] = {}
        if response_format:
            kwargs["response_format"] = response_format

        messages: list[dict[str, str]] = [{"role": "system", "content": system_prompt}]
        if few_shot_messages:
            messages.extend(few_shot_messages)
        messages.append({"role": "user", "content": user_message})

        response = self._client.chat.completions.create(
            model=self._deployment,
            messages=messages,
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
        self._client = AIProjectClient.from_connection_string(
            conn_str=settings.ai_foundry_project_connection_string,
            credential=DefaultAzureCredential(),
        )

    def invoke_agent(self, agent_id: str, messages: list[dict[str, Any]]) -> dict[str, Any]:
        """Invoke an AI Foundry agent via a thread/run and return the response.

        agent_id is the Foundry agent ID (AI_FOUNDRY_AGENT_*_ID env vars).
        """
        thread = self._client.agents.create_thread()
        logger.debug("Created thread %s for agent %s", thread.id, agent_id)

        for msg in messages:
            self._client.agents.create_message(
                thread_id=thread.id,
                role=msg["role"],
                content=msg["content"] if isinstance(msg["content"], str) else json.dumps(msg["content"]),
            )

        run = self._client.agents.create_and_process_run(
            thread_id=thread.id,
            agent_id=agent_id,
        )

        if run.status == "failed":
            raise RuntimeError(f"Agent run {run.id} failed: {run.last_error}")

        response_messages = self._client.agents.list_messages(thread_id=thread.id)
        for msg in response_messages.data:
            if msg.role == "assistant" and msg.content:
                text_block = msg.content[0]
                raw = getattr(getattr(text_block, "text", None), "value", "") or ""
                return {"content": raw, "run_id": run.id, "thread_id": thread.id}

        return {"content": "", "run_id": run.id, "thread_id": thread.id}
