"""One-time script to create the 4 AI Foundry agents and print their IDs.

Usage:
    python scripts/provision_agents.py

Prerequisites:
    - AI_FOUNDRY_PROJECT_ENDPOINT set in the environment (or derived automatically)
    - AZURE_OPENAI_DEPLOYMENT_GPT4O set (defaults to 'gpt-4o')
    - azure-ai-agents and azure-identity installed
    - Logged in via `az login` (DefaultAzureCredential)

After running, copy the printed agent IDs into Key Vault or set them in the environment:
    AI_FOUNDRY_AGENT_THREAT_ANALYSIS_ID=<id>
    AI_FOUNDRY_AGENT_NARRATIVE_ID=<id>
    AI_FOUNDRY_AGENT_IR_ASSISTANT_ID=<id>
    AI_FOUNDRY_AGENT_ORCHESTRATOR_ID=<id>
"""
from __future__ import annotations

import os
from pathlib import Path

from azure.ai.agents import AgentsClient
from azure.identity import DefaultAzureCredential

# Support legacy connection-string env var or explicit endpoint env var.
# Connection string format: <host>;<subscription>;<rg>;<project>
_CONN_STR = os.environ.get("AI_FOUNDRY_PROJECT_CONNECTION_STRING", "")
_EXPLICIT_ENDPOINT = os.environ.get("AI_FOUNDRY_PROJECT_ENDPOINT", "")

_DEFAULT_ENDPOINT = (
    "https://eastus2.api.azureml.ms/agents/v1.0/subscriptions/"
    "7fd7ff58-e9f2-4046-bbde-1f079336a8a2/resourceGroups/"
    "rg-cyber-incident-mvp/providers/Microsoft.MachineLearningServices/"
    "workspaces/cyber-incident-ai-proj-dev"
)

PROJECT_ENDPOINT: str = _EXPLICIT_ENDPOINT or _DEFAULT_ENDPOINT
MODEL = os.environ.get("AZURE_OPENAI_DEPLOYMENT_GPT4O", "gpt-4o")

PROMPTS_ROOT = Path(__file__).parent.parent / "backend"

AGENTS: list[dict] = [
    {
        "key": "THREAT_ANALYSIS",
        "name": "threat-analysis-agent",
        "prompt_file": PROMPTS_ROOT / "threat_analysis" / "prompts" / "system_message.txt",
        "description": "MITRE ATT&CK classification of correlated event chains",
    },
    {
        "key": "NARRATIVE",
        "name": "narrative-builder-agent",
        "prompt_file": PROMPTS_ROOT / "narrative" / "prompts" / "narrative_system.txt",
        "description": "Generates executive summary, MITRE timeline, attacker storyline, and recommendations",
    },
    {
        "key": "IR_ASSISTANT",
        "name": "ir-assistant-agent",
        "prompt_file": PROMPTS_ROOT / "ir_assistant" / "prompts" / "assistant_system.txt",
        "description": "Conversational incident response assistant with graph and knowledge base access",
    },
    {
        "key": "ORCHESTRATOR",
        "name": "orchestrator-agent",
        "prompt_file": PROMPTS_ROOT / "orchestrator" / "prompts" / "orchestrator_system.txt",
        "description": "Coordinates the correlate -> classify -> narrate pipeline",
    },
]


def load_prompt(path: Path) -> str:
    if not path.exists():
        raise FileNotFoundError(f"Prompt file not found: {path}")
    return path.read_text(encoding="utf-8").strip()


def provision_agents(client: AgentsClient) -> dict[str, str]:
    ids: dict[str, str] = {}

    existing = {a.name: a.id for a in client.list_agents()}
    print(f"Found {len(existing)} existing agent(s) in project.\n")

    for spec in AGENTS:
        name = spec["name"]
        instructions = load_prompt(spec["prompt_file"])

        if name in existing:
            agent_id = existing[name]
            print(f"  [SKIP]   {name} already exists -> {agent_id}")
        else:
            agent = client.create_agent(
                model=MODEL,
                name=name,
                instructions=instructions,
                description=spec["description"],
            )
            agent_id = agent.id
            print(f"  [CREATE] {name} -> {agent_id}")

        ids[spec["key"]] = agent_id

    return ids


def print_env_block(ids: dict[str, str]) -> None:
    print("\n─── Add these to Key Vault / .env ───────────────────────────────────")
    for key, agent_id in ids.items():
        print(f"AI_FOUNDRY_AGENT_{key}_ID={agent_id}")
    print("─────────────────────────────────────────────────────────────────────")


def main() -> None:
    print(f"Connecting to AI Foundry project endpoint: {PROJECT_ENDPOINT.split('/workspaces/')[-1]}")
    print(f"Using model deployment: {MODEL}\n")

    client = AgentsClient(
        endpoint=PROJECT_ENDPOINT,
        credential=DefaultAzureCredential(),
    )

    ids = provision_agents(client)
    print_env_block(ids)


if __name__ == "__main__":
    main()
