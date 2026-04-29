<#
.SYNOPSIS
    Generates backend/local.settings.json by pulling secrets from Azure Key Vault
    and resource endpoints from the deployed resource group.

.DESCRIPTION
    Each developer runs this once after 'az login'. No secrets are shared manually.
    Requires: az CLI logged in, Key Vault Secrets User role on the Key Vault for the selected
    environment (cyber-incident-kv-<Env>, for example cyber-incident-kv-dev when -Env dev).

.EXAMPLE
    .\scripts\generate-local-settings.ps1
    .\scripts\generate-local-settings.ps1 -Env prod
#>

param(
    [string]$Env = "dev",
    [string]$ResourceGroup = "rg-cyber-incident-mvp"
)

$ErrorActionPreference = "Stop"

# Helper: run an az command and throw immediately on non-zero exit code.
# Stderr is NOT redirected, so real error messages surface in the console.
function Invoke-Az {
    $result = az @args
    if ($LASTEXITCODE -ne 0) {
        throw "az command failed (exit $LASTEXITCODE): az $($args -join ' ')"
    }
    return $result
}

# Try to fetch a Key Vault secret. Returns "" if the secret does not exist
# (so the script does not break when optional secrets like ADX SP are not seeded yet).
function Get-KvSecretOrEmpty {
    param([string]$VaultName, [string]$SecretName)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $val = az keyvault secret show --vault-name $VaultName --name $SecretName --query "value" -o tsv 2>$null
    $ErrorActionPreference = $prev
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($val)) {
        Write-Host "  (optional) secret '$SecretName' not found in $VaultName - leaving blank" -ForegroundColor DarkYellow
        return ""
    }
    return $val
}

Write-Host "Pulling secrets and endpoints for env=$Env ..." -ForegroundColor Cyan

# Resource names (must match Bicep naming convention)
$prefix       = "cyber-incident"
$kvName       = "$prefix-kv-$Env"
$openAiName   = "$prefix-openai-$Env"
$cosmosName   = "$prefix-cosmos-$Env"
$searchName   = "$prefix-search-$Env"
$storageName  = "cyberincidentsa$Env"
$adxName      = "cyberincidentadx$Env"

# Pull secrets from Key Vault
Write-Host "  Key Vault: $kvName" -ForegroundColor Gray
$openAiKey       = Invoke-Az keyvault secret show --vault-name $kvName --name "AZURE-OPENAI-KEY" --query "value" -o tsv
$cosmosKey       = Invoke-Az keyvault secret show --vault-name $kvName --name "COSMOS-KEY" --query "value" -o tsv
$searchKey       = Invoke-Az keyvault secret show --vault-name $kvName --name "AZURE-SEARCH-KEY" --query "value" -o tsv
$blobConnStr     = Invoke-Az keyvault secret show --vault-name $kvName --name "AZURE-BLOB-CONNECTION-STRING" --query "value" -o tsv
$swaDeployToken  = Get-KvSecretOrEmpty -VaultName $kvName -SecretName "SWA-DEPLOYMENT-TOKEN"

# Optional: ADX service principal credentials (for local ADX ingestion)
$adxClientId     = Get-KvSecretOrEmpty -VaultName $kvName -SecretName "ADX-CLIENT-ID"
$adxClientSecret = Get-KvSecretOrEmpty -VaultName $kvName -SecretName "ADX-CLIENT-SECRET"

# Optional: AI Foundry agent IDs (populated once agents are deployed)
$foundryThreatId    = Get-KvSecretOrEmpty -VaultName $kvName -SecretName "AI-FOUNDRY-AGENT-THREAT-ANALYSIS-ID"
$foundryNarrativeId = Get-KvSecretOrEmpty -VaultName $kvName -SecretName "AI-FOUNDRY-AGENT-NARRATIVE-ID"
$foundryIrAsstId    = Get-KvSecretOrEmpty -VaultName $kvName -SecretName "AI-FOUNDRY-AGENT-IR-ASSISTANT-ID"
$foundryOrchId      = Get-KvSecretOrEmpty -VaultName $kvName -SecretName "AI-FOUNDRY-AGENT-ORCHESTRATOR-ID"

# Pull endpoints from resources
Write-Host "  Fetching resource endpoints..." -ForegroundColor Gray
$openAiEndpoint  = Invoke-Az cognitiveservices account show --name $openAiName --resource-group $ResourceGroup --query "properties.endpoint" -o tsv
$cosmosEndpoint  = Invoke-Az cosmosdb show --name $cosmosName --resource-group $ResourceGroup --query "documentEndpoint" -o tsv
$kvUri           = "https://$kvName.vault.azure.net/"
$searchEndpoint  = "https://$searchName.search.windows.net"

# ADX info
$adxLocation     = Invoke-Az kusto cluster show --name $adxName --resource-group $ResourceGroup --query "location" -o tsv
$adxClusterUri   = "https://$adxName.$adxLocation.kusto.windows.net"

# Storage connection string
$storageConnStr  = Invoke-Az storage account show-connection-string --name $storageName --resource-group $ResourceGroup --query "connectionString" -o tsv

# Cosmos Gremlin endpoint
$gremlinEndpoint = "wss://$cosmosName.gremlin.cosmos.azure.com:443/"

# Tenant ID
$tenantId = Invoke-Az account show --query "tenantId" -o tsv

# Build the JSON
$settings = @{
    IsEncrypted = $false
    Values = [ordered]@{
        FUNCTIONS_WORKER_RUNTIME          = "python"
        AZURE_FUNCTIONS_ENVIRONMENT       = "Development"
        AzureWebJobsStorage               = $storageConnStr

        AZURE_OPENAI_ENDPOINT             = $openAiEndpoint
        AZURE_OPENAI_KEY                  = $openAiKey
        AZURE_OPENAI_DEPLOYMENT_GPT4O     = "gpt-4o"
        AZURE_OPENAI_DEPLOYMENT_EMBEDDING = "text-embedding-ada-002"
        AZURE_OPENAI_API_VERSION          = "2024-02-01"

        AI_FOUNDRY_PROJECT_CONNECTION_STRING  = if ($foundryThreatId) {
            # Format: <endpoint>;<subscription_id>;<resource_group>/<project_name>
            $sub = Invoke-Az account show --query "id" -o tsv
            "https://eastus2.api.azureml.ms;$sub;$ResourceGroup;$prefix-ai-proj-$Env"
        } else { "" }
        AI_FOUNDRY_AGENT_THREAT_ANALYSIS_ID   = $foundryThreatId
        AI_FOUNDRY_AGENT_NARRATIVE_ID         = $foundryNarrativeId
        AI_FOUNDRY_AGENT_IR_ASSISTANT_ID      = $foundryIrAsstId
        AI_FOUNDRY_AGENT_ORCHESTRATOR_ID      = $foundryOrchId

        COSMOS_ENDPOINT                   = $cosmosEndpoint
        COSMOS_KEY                        = $cosmosKey
        COSMOS_DATABASE                   = "cyber-incident-db"
        COSMOS_GRAPH                      = "unified-incident-graph"
        COSMOS_GREMLIN_ENDPOINT           = $gremlinEndpoint

        ADX_CLUSTER_URI                   = $adxClusterUri
        ADX_DATABASE                      = "cyber-incidents"
        ADX_TABLE_EVENTS                  = "NormalizedEvents"
        ADX_CLIENT_ID                     = $adxClientId
        ADX_CLIENT_SECRET                 = $adxClientSecret
        ADX_TENANT_ID                     = $tenantId

        AZURE_SEARCH_ENDPOINT             = $searchEndpoint
        AZURE_SEARCH_KEY                  = $searchKey
        AZURE_SEARCH_INDEX_MITRE          = "mitre-techniques"
        AZURE_SEARCH_INDEX_SIGMA          = "sigma-rules"

        AZURE_BLOB_CONNECTION_STRING      = $blobConnStr
        BLOB_CONTAINER_RAW_LOGS           = "raw-logs"
        BLOB_CONTAINER_REPORTS            = "ir-reports"

        SWA_DEPLOYMENT_TOKEN              = $swaDeployToken

        KEY_VAULT_URI                     = $kvUri
    }
}

$outPath = Join-Path $PSScriptRoot "..\backend\local.settings.json"
$settings | ConvertTo-Json -Depth 3 | Set-Content -Path $outPath -Encoding UTF8

Write-Host "`nGenerated: $outPath" -ForegroundColor Green
Write-Host "Done. Never commit this file (it's in .gitignore)." -ForegroundColor Yellow
