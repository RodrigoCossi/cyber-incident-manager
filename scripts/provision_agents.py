"""One-time script to create the 4 AI Foundry agents and print their IDs.

Usage:
    python scripts/provision_agents.py

Prerequisites:
    - AI_FOUNDRY_PROJECT_CONNECTION_STRING set in the environment
    - AZURE_OPENAI_DEPLOYMENT_GPT4O set (defaults to 'gpt-4o')
    - azure-ai-projects and azure-identity installed
    - Logged in via `az login` (DefaultAzureCredential)

After running, copy the printed agent IDs into Key Vault or set them in the environment:
    AI_FOUNDRY_AGENT_THREAT_ANALYSIS_ID=<id>
    AI_FOUNDRY_AGENT_NARRATIVE_ID=<id>
    AI_FOUNDRY_AGENT_IR_ASSISTANT_ID=<id>
    AI_FOUNDRY_AGENT_ORCHESTRATOR_ID=<id>
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from azure.ai.projects import AIProjectClient
from azure.identity import DefaultAzureCredential

PROJECT_CONNECTION_STRING = os.environ.get("AI_FOUNDRY_PROJECT_CONNECTION_STRING", "")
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
        "description": "Coordinates the correlate → classify → narrate pipeline",
    },
]


def load_prompt(path: Path) -> str:
    if not path.exists():
        raise FileNotFoundError(f"Prompt file not found: {path}")
    return path.read_text(encoding="utf-8").strip()


def provision_agents(client: AIProjectClient) -> dict[str, str]:
    ids: dict[str, str] = {}

    # List existing agents to avoid duplicates
    existing = {a.name: a.id for a in client.agents.list_agents().data}
    print(f"Found {len(existing)} existing agent(s) in project.\n")

    for spec in AGENTS:
        name = spec["name"]
        instructions = load_prompt(spec["prompt_file"])

        if name in existing:
            agent_id = existing[name]
            print(f"  [SKIP]   {name} already exists → {agent_id}")
        else:
            agent = client.agents.create_agent(
                model=MODEL,
                name=name,
                instructions=instructions,
                description=spec["description"],
            )
            agent_id = agent.id
            print(f"  [CREATE] {name} → {agent_id}")

        ids[spec["key"]] = agent_id

    return ids


def print_env_block(ids: dict[str, str]) -> None:
    print("\n─── Add these to Key Vault / .env ───────────────────────────────────")
    for key, agent_id in ids.items():
        print(f"AI_FOUNDRY_AGENT_{key}_ID={agent_id}")
    print("─────────────────────────────────────────────────────────────────────")


def main() -> None:
    if not PROJECT_CONNECTION_STRING:
        print("ERROR: AI_FOUNDRY_PROJECT_CONNECTION_STRING is not set.", file=sys.stderr)
        sys.exit(1)

    # Print only the host segment to avoid leaking subscription/RG identifiers in logs
    host = PROJECT_CONNECTION_STRING.split(";")[0]
    print(f"Connecting to AI Foundry project: {host}")
    print(f"Using model deployment: {MODEL}\n")

    client = AIProjectClient.from_connection_string(
        conn_str=PROJECT_CONNECTION_STRING,
        credential=DefaultAzureCredential(),
    )

    ids = provision_agents(client)
    print_env_block(ids)


if __name__ == "__main__":
    main()
