#!/usr/bin/env bash
# generate-local-settings.sh — macOS equivalent of generate-local-settings.ps1
#
# Pulls secrets from Azure Key Vault and resource endpoints from the deployed
# resource group, then writes backend/local.settings.json.
#
# Usage:
#   ./scripts/generate-local-settings.sh             # env=dev (default)
#   ./scripts/generate-local-settings.sh prod         # env=prod
#
# Requirements: az CLI installed and logged in (az login).

set -euo pipefail

ENV="${1:-dev}"
RESOURCE_GROUP="rg-cyber-incident-mvp"

PREFIX="cyber-incident"
KV_NAME="$PREFIX-kv-$ENV"
OPENAI_NAME="$PREFIX-openai-$ENV"
COSMOS_NAME="$PREFIX-cosmos-$ENV"
SEARCH_NAME="$PREFIX-search-$ENV"
STORAGE_NAME="cyberincidentsa$ENV"
ADX_NAME="cyberincidentadx$ENV"

echo "Pulling secrets and endpoints for env=$ENV ..."

# Helper: fetch a Key Vault secret; returns "" if not found (optional secrets).
kv_secret() {
    local vault="$1" secret="$2"
    local val
    val=$(az keyvault secret show --vault-name "$vault" --name "$secret" \
          --query "value" -o tsv 2>/dev/null) || true
    if [[ -z "$val" ]]; then
        echo "  (optional) secret '$secret' not found in $vault — leaving blank" >&2
    fi
    echo "$val"
}

echo "  Key Vault: $KV_NAME"
OPENAI_KEY=$(az keyvault secret show --vault-name "$KV_NAME" --name "AZURE-OPENAI-KEY"           --query "value" -o tsv)
COSMOS_KEY=$(az keyvault secret show --vault-name "$KV_NAME" --name "COSMOS-KEY"                 --query "value" -o tsv)
SEARCH_KEY=$(az keyvault secret show --vault-name "$KV_NAME" --name "AZURE-SEARCH-KEY"           --query "value" -o tsv)
BLOB_CONN=$(az keyvault secret show  --vault-name "$KV_NAME" --name "AZURE-BLOB-CONNECTION-STRING" --query "value" -o tsv)
SWA_TOKEN=$(kv_secret "$KV_NAME" "SWA-DEPLOYMENT-TOKEN")

# Optional: ADX service principal
ADX_CLIENT_ID=$(kv_secret     "$KV_NAME" "ADX-CLIENT-ID")
ADX_CLIENT_SECRET=$(kv_secret "$KV_NAME" "ADX-CLIENT-SECRET")

# Optional: AI Foundry agent IDs
FOUNDRY_THREAT_ID=$(kv_secret    "$KV_NAME" "AI-FOUNDRY-AGENT-THREAT-ANALYSIS-ID")
FOUNDRY_NARRATIVE_ID=$(kv_secret "$KV_NAME" "AI-FOUNDRY-AGENT-NARRATIVE-ID")
FOUNDRY_IR_ASST_ID=$(kv_secret   "$KV_NAME" "AI-FOUNDRY-AGENT-IR-ASSISTANT-ID")
FOUNDRY_ORCH_ID=$(kv_secret      "$KV_NAME" "AI-FOUNDRY-AGENT-ORCHESTRATOR-ID")

echo "  Fetching resource endpoints..."
OPENAI_ENDPOINT=$(az cognitiveservices account show \
    --name "$OPENAI_NAME" --resource-group "$RESOURCE_GROUP" \
    --query "properties.endpoint" -o tsv)

COSMOS_ENDPOINT=$(az cosmosdb show \
    --name "$COSMOS_NAME" --resource-group "$RESOURCE_GROUP" \
    --query "documentEndpoint" -o tsv)

STORAGE_CONN=$(az storage account show-connection-string \
    --name "$STORAGE_NAME" --resource-group "$RESOURCE_GROUP" \
    --query "connectionString" -o tsv)

ADX_LOCATION=$(az kusto cluster show \
    --name "$ADX_NAME" --resource-group "$RESOURCE_GROUP" \
    --query "location" -o tsv)
ADX_CLUSTER_URI="https://$ADX_NAME.$ADX_LOCATION.kusto.windows.net"

KV_URI="https://$KV_NAME.vault.azure.net/"
GREMLIN_ENDPOINT="wss://$COSMOS_NAME.gremlin.cosmos.azure.com:443/"
SEARCH_ENDPOINT="https://$SEARCH_NAME.search.windows.net"
TENANT_ID=$(az account show --query "tenantId" -o tsv)
SUB_ID=$(az account show --query "id" -o tsv)

# AI Foundry project connection string (format: endpoint;sub;rg;project)
if [[ -n "$FOUNDRY_THREAT_ID" ]]; then
    FOUNDRY_CONN="https://eastus2.api.azureml.ms;$SUB_ID;$RESOURCE_GROUP;$PREFIX-ai-proj-$ENV"
else
    FOUNDRY_CONN=""
fi

OUT_PATH="$(dirname "$0")/../backend/local.settings.json"

cat > "$OUT_PATH" <<EOF
{
  "IsEncrypted": false,
  "Values": {
    "FUNCTIONS_WORKER_RUNTIME": "python",
    "AZURE_FUNCTIONS_ENVIRONMENT": "Development",
    "AzureWebJobsStorage": "$STORAGE_CONN",

    "AZURE_OPENAI_ENDPOINT": "$OPENAI_ENDPOINT",
    "AZURE_OPENAI_KEY": "$OPENAI_KEY",
    "AZURE_OPENAI_DEPLOYMENT_GPT4O": "gpt-4o",
    "AZURE_OPENAI_DEPLOYMENT_EMBEDDING": "text-embedding-ada-002",
    "AZURE_OPENAI_API_VERSION": "2024-02-01",

    "AI_FOUNDRY_PROJECT_CONNECTION_STRING": "$FOUNDRY_CONN",
    "AI_FOUNDRY_AGENT_THREAT_ANALYSIS_ID": "$FOUNDRY_THREAT_ID",
    "AI_FOUNDRY_AGENT_NARRATIVE_ID": "$FOUNDRY_NARRATIVE_ID",
    "AI_FOUNDRY_AGENT_IR_ASSISTANT_ID": "$FOUNDRY_IR_ASST_ID",
    "AI_FOUNDRY_AGENT_ORCHESTRATOR_ID": "$FOUNDRY_ORCH_ID",

    "COSMOS_ENDPOINT": "$COSMOS_ENDPOINT",
    "COSMOS_KEY": "$COSMOS_KEY",
    "COSMOS_DATABASE": "cyber-incident-db",
    "COSMOS_GRAPH": "unified-incident-graph",
    "COSMOS_GREMLIN_ENDPOINT": "$GREMLIN_ENDPOINT",

    "ADX_CLUSTER_URI": "$ADX_CLUSTER_URI",
    "ADX_DATABASE": "cyber-incidents",
    "ADX_TABLE_EVENTS": "NormalizedEvents",
    "ADX_CLIENT_ID": "$ADX_CLIENT_ID",
    "ADX_CLIENT_SECRET": "$ADX_CLIENT_SECRET",
    "ADX_TENANT_ID": "$TENANT_ID",

    "AZURE_SEARCH_ENDPOINT": "$SEARCH_ENDPOINT",
    "AZURE_SEARCH_KEY": "$SEARCH_KEY",
    "AZURE_SEARCH_INDEX_MITRE": "mitre-techniques",
    "AZURE_SEARCH_INDEX_SIGMA": "sigma-rules",

    "AZURE_BLOB_CONNECTION_STRING": "$BLOB_CONN",
    "BLOB_CONTAINER_RAW_LOGS": "raw-logs",
    "BLOB_CONTAINER_REPORTS": "ir-reports",

    "SWA_DEPLOYMENT_TOKEN": "$SWA_TOKEN",
    "KEY_VAULT_URI": "$KV_URI"
  }
}
EOF

echo ""
echo "Generated: $OUT_PATH"
echo "Done. Never commit this file (it is in .gitignore)."
