"""Azure OpenAI / AI Foundry SDK wrapper stub.

TODO: S2-B1 — Wire up real GPT-4o calls and AI Foundry agent invocations.
"""
from typing import Any
from .config import settings


class OpenAIClient:
    """Wrapper for Azure OpenAI chat completions and AI Foundry agent calls."""

    def __init__(self) -> None:
        # TODO: S2-B1 — Initialise openai.AzureOpenAI(endpoint, api_key, api_version)
        self._endpoint = settings.azure_openai_endpoint
        self._deployment = settings.azure_openai_deployment_gpt4o
        self._api_version = settings.azure_openai_api_version

    def chat(
        self,
        system_prompt: str,
        user_message: str,
        temperature: float = 0.0,
        response_format: dict[str, str] | None = None,
    ) -> str:
        """Send a chat completion request and return the raw response string."""
        # TODO: S2-B1 — client.chat.completions.create(model=deployment, messages=[...])
        raise NotImplementedError("OpenAIClient.chat — TODO: S2-B1")

    def embed(self, text: str) -> list[float]:
        """Generate a vector embedding for the given text."""
        # TODO: S1-B3 — client.embeddings.create(model=embedding_deployment, input=text)
        raise NotImplementedError("OpenAIClient.embed — TODO: S1-B3")


class FoundryAgentClient:
    """Thin wrapper for invoking AI Foundry agents via the Azure AI Projects SDK."""

    def __init__(self) -> None:
        # TODO: S1-B1 — Initialise AIProjectClient from azure.ai.projects
        self._endpoint = settings.ai_foundry_project_endpoint

    def invoke_agent(self, agent_id: str, messages: list[dict[str, Any]]) -> dict[str, Any]:
        """Invoke a named AI Foundry agent and return the structured response."""
        # TODO: S1-B1 — AIProjectClient.agents.create_and_process_run(agent_id, thread)
        raise NotImplementedError("FoundryAgentClient.invoke_agent — TODO: S1-B1")
