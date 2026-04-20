"""Centralised configuration loaded from environment variables / Azure Key Vault."""
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    # Azure OpenAI
    azure_openai_endpoint: str = os.getenv("AZURE_OPENAI_ENDPOINT", "")
    azure_openai_key: str = os.getenv("AZURE_OPENAI_KEY", "")
    azure_openai_deployment_gpt4o: str = os.getenv("AZURE_OPENAI_DEPLOYMENT_GPT4O", "gpt-4o")
    azure_openai_deployment_embedding: str = os.getenv(
        "AZURE_OPENAI_DEPLOYMENT_EMBEDDING", "text-embedding-ada-002"
    )
    azure_openai_api_version: str = os.getenv("AZURE_OPENAI_API_VERSION", "2024-02-01")

    # Microsoft AI Foundry
    ai_foundry_project_connection_string: str = os.getenv("AI_FOUNDRY_PROJECT_CONNECTION_STRING", "")
    ai_foundry_agent_threat_analysis: str = os.getenv("AI_FOUNDRY_AGENT_THREAT_ANALYSIS_ID", "")
    ai_foundry_agent_narrative: str = os.getenv("AI_FOUNDRY_AGENT_NARRATIVE_ID", "")
    ai_foundry_agent_ir_assistant: str = os.getenv("AI_FOUNDRY_AGENT_IR_ASSISTANT_ID", "")
    ai_foundry_agent_orchestrator: str = os.getenv("AI_FOUNDRY_AGENT_ORCHESTRATOR_ID", "")

    # Cosmos DB (Gremlin)
    cosmos_endpoint: str = os.getenv("COSMOS_ENDPOINT", "")
    cosmos_key: str = os.getenv("COSMOS_KEY", "")
    cosmos_database: str = os.getenv("COSMOS_DATABASE", "cyber-incident-db")
    cosmos_graph: str = os.getenv("COSMOS_GRAPH", "unified-incident-graph")
    cosmos_gremlin_endpoint: str = os.getenv("COSMOS_GREMLIN_ENDPOINT", "")

    # Azure Data Explorer
    adx_cluster_uri: str = os.getenv("ADX_CLUSTER_URI", "")
    adx_database: str = os.getenv("ADX_DATABASE", "cyber-incidents")
    adx_table_events: str = os.getenv("ADX_TABLE_EVENTS", "NormalizedEvents")
    adx_client_id: str = os.getenv("ADX_CLIENT_ID", "")
    adx_client_secret: str = os.getenv("ADX_CLIENT_SECRET", "")
    adx_tenant_id: str = os.getenv("ADX_TENANT_ID", "")

    # Azure AI Search
    search_endpoint: str = os.getenv("AZURE_SEARCH_ENDPOINT", "")
    search_key: str = os.getenv("AZURE_SEARCH_KEY", "")
    search_index_mitre: str = os.getenv("AZURE_SEARCH_INDEX_MITRE", "mitre-techniques")
    search_index_sigma: str = os.getenv("AZURE_SEARCH_INDEX_SIGMA", "sigma-rules")

    # Azure Blob Storage
    blob_connection_string: str = os.getenv("AZURE_BLOB_CONNECTION_STRING", "")
    blob_container_raw_logs: str = os.getenv("BLOB_CONTAINER_RAW_LOGS", "raw-logs")
    blob_container_reports: str = os.getenv("BLOB_CONTAINER_REPORTS", "ir-reports")

    # Azure Key Vault
    key_vault_uri: str = os.getenv("KEY_VAULT_URI", "")

    # Azure Functions runtime
    functions_worker_runtime: str = os.getenv("FUNCTIONS_WORKER_RUNTIME", "python")
    azure_functions_environment: str = os.getenv("AZURE_FUNCTIONS_ENVIRONMENT", "Development")


settings = Settings()
