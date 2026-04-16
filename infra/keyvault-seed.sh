#!/usr/bin/env bash
# TODO: S1-A1 - Seed Azure Key Vault with secrets after Bicep provisioning.
# Run this script once after 'az deployment group create' completes.
# Prerequisites: az CLI logged in, KEYVAULT_NAME env var set.

set -euo pipefail

KEYVAULT_NAME="${KEYVAULT_NAME:-<your-keyvault-name>}"

echo "Seeding Key Vault: $KEYVAULT_NAME"

# Azure OpenAI
az keyvault secret set --vault-name "$KEYVAULT_NAME" \
  --name "AZURE-OPENAI-KEY" \
  --value "${AZURE_OPENAI_KEY:?AZURE_OPENAI_KEY not set}"

# Cosmos DB
az keyvault secret set --vault-name "$KEYVAULT_NAME" \
  --name "COSMOS-KEY" \
  --value "${COSMOS_KEY:?COSMOS_KEY not set}"

# Azure AI Search
az keyvault secret set --vault-name "$KEYVAULT_NAME" \
  --name "AZURE-SEARCH-KEY" \
  --value "${AZURE_SEARCH_KEY:?AZURE_SEARCH_KEY not set}"

# ADX service principal secret
az keyvault secret set --vault-name "$KEYVAULT_NAME" \
  --name "ADX-CLIENT-SECRET" \
  --value "${ADX_CLIENT_SECRET:?ADX_CLIENT_SECRET not set}"

# Blob Storage connection string
az keyvault secret set --vault-name "$KEYVAULT_NAME" \
  --name "AZURE-BLOB-CONNECTION-STRING" \
  --value "${AZURE_BLOB_CONNECTION_STRING:?AZURE_BLOB_CONNECTION_STRING not set}"

echo "Key Vault seeding complete."
