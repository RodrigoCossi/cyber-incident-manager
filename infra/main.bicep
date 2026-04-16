// TODO: S1-A1 - Provision all Azure resources via Bicep

@description('Environment name used as a suffix for all resource names')
param env string = 'dev'

@description('Azure region for all resources')
param location string = resourceGroup().location

@description('GPT-4o model deployment capacity (TPM thousands)')
param openAiCapacity int = 30

// ---------------------------------------------------------------------------
// Variables
// ---------------------------------------------------------------------------

var prefix = 'cyber-incident'
var suffix = '-${env}'

var openAiName        = '${prefix}-openai${suffix}'
var aiFoundryHubName  = '${prefix}-ai-hub${suffix}'
var aiFoundryProjName = '${prefix}-ai-proj${suffix}'
var cosmosName        = '${prefix}-cosmos${suffix}'
var adxClusterName    = replace('${prefix}adx${suffix}', '-', '')
var searchName        = '${prefix}-search${suffix}'
var storagePrefix     = replace('${prefix}sa${suffix}', '-', '')
var storageName       = take(storagePrefix, 24)
var funcPlanName      = '${prefix}-funcplan${suffix}'
var funcAppName       = '${prefix}-func${suffix}'
var staticWebAppName  = '${prefix}-swa${suffix}'
var keyVaultName      = take('${prefix}-kv${suffix}', 24)
var logWorkspaceName  = '${prefix}-law${suffix}'

// ---------------------------------------------------------------------------
// Log Analytics Workspace (shared observability)
// ---------------------------------------------------------------------------

resource logWorkspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: logWorkspaceName
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
  }
}

// ---------------------------------------------------------------------------
// Azure Key Vault
// ---------------------------------------------------------------------------

resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: keyVaultName
  location: location
  properties: {
    sku: { family: 'A', name: 'standard' }
    tenantId: subscription().tenantId
    enableRbacAuthorization: true
    softDeleteRetentionInDays: 7
  }
}

// ---------------------------------------------------------------------------
// Azure OpenAI Service
// ---------------------------------------------------------------------------

resource openAi 'Microsoft.CognitiveServices/accounts@2023-10-01-preview' = {
  name: openAiName
  location: location
  kind: 'OpenAI'
  sku: { name: 'S0' }
  properties: {
    publicNetworkAccess: 'Enabled'
    customSubDomainName: openAiName
  }
}

resource gpt4oDeployment 'Microsoft.CognitiveServices/accounts/deployments@2023-10-01-preview' = {
  parent: openAi
  name: 'gpt-4o'
  sku: { name: 'Standard', capacity: openAiCapacity }
  properties: {
    model: { format: 'OpenAI', name: 'gpt-4o', version: '2024-05-13' }
  }
}

resource embeddingDeployment 'Microsoft.CognitiveServices/accounts/deployments@2023-10-01-preview' = {
  parent: openAi
  name: 'text-embedding-ada-002'
  sku: { name: 'Standard', capacity: 30 }
  properties: {
    model: { format: 'OpenAI', name: 'text-embedding-ada-002', version: '2' }
  }
  dependsOn: [gpt4oDeployment]
}

// ---------------------------------------------------------------------------
// Microsoft AI Foundry (Azure AI Studio Hub + Project)
// ---------------------------------------------------------------------------

resource aiHub 'Microsoft.MachineLearningServices/workspaces@2024-04-01' = {
  name: aiFoundryHubName
  location: location
  kind: 'Hub'
  identity: { type: 'SystemAssigned' }
  properties: {
    friendlyName: 'Cyber Incident AI Hub'
    keyVault: keyVault.id
    storageAccount: storageAccount.id
    publicNetworkAccess: 'Enabled'
  }
}

resource aiProject 'Microsoft.MachineLearningServices/workspaces@2024-04-01' = {
  name: aiFoundryProjName
  location: location
  kind: 'Project'
  identity: { type: 'SystemAssigned' }
  properties: {
    friendlyName: 'Cyber Incident MVP'
    hubResourceId: aiHub.id
  }
}

// ---------------------------------------------------------------------------
// Azure Cosmos DB (Gremlin API)
// ---------------------------------------------------------------------------

resource cosmos 'Microsoft.DocumentDB/databaseAccounts@2024-02-15-preview' = {
  name: cosmosName
  location: location
  kind: 'GlobalDocumentDB'
  properties: {
    databaseAccountOfferType: 'Standard'
    capabilities: [{ name: 'EnableGremlin' }]
    locations: [{ locationName: location, failoverPriority: 0 }]
    consistencyPolicy: { defaultConsistencyLevel: 'Session' }
    enableFreeTier: false
  }
}

resource cosmosDb 'Microsoft.DocumentDB/databaseAccounts/gremlinDatabases@2024-02-15-preview' = {
  parent: cosmos
  name: 'cyber-incident-db'
  properties: {
    resource: { id: 'cyber-incident-db' }
  }
}

resource cosmosGraph 'Microsoft.DocumentDB/databaseAccounts/gremlinDatabases/graphs@2024-02-15-preview' = {
  parent: cosmosDb
  name: 'unified-incident-graph'
  properties: {
    resource: {
      id: 'unified-incident-graph'
      partitionKey: { paths: ['/incident_id'], kind: 'Hash' }
      indexingPolicy: { indexingMode: 'consistent' }
    }
    options: { throughput: 400 }
  }
}

// ---------------------------------------------------------------------------
// Azure Data Explorer (ADX)
// ---------------------------------------------------------------------------

resource adxCluster 'Microsoft.Kusto/clusters@2023-08-15' = {
  name: adxClusterName
  location: location
  sku: { name: 'Dev(No SLA)_Standard_D11_v2', tier: 'Basic', capacity: 1 }
  properties: {
    enableStreamingIngest: true
    enablePurge: false
  }
}

resource adxDatabase 'Microsoft.Kusto/clusters/databases@2023-08-15' = {
  parent: adxCluster
  name: 'cyber-incidents'
  location: location
  kind: 'ReadWrite'
  properties: {
    softDeletePeriod: 'P365D'
    hotCachePeriod: 'P7D'
  }
}

// ---------------------------------------------------------------------------
// Azure AI Search
// ---------------------------------------------------------------------------

resource search 'Microsoft.Search/searchServices@2023-11-01' = {
  name: searchName
  location: location
  sku: { name: 'basic' }
  properties: {
    replicaCount: 1
    partitionCount: 1
    publicNetworkAccess: 'enabled'
    semanticSearch: 'free'
  }
}

// ---------------------------------------------------------------------------
// Azure Blob Storage
// ---------------------------------------------------------------------------

resource storageAccount 'Microsoft.Storage/storageAccounts@2023-04-01' = {
  name: storageName
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    supportsHttpsTrafficOnly: true
  }
}

resource rawLogsContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-04-01' = {
  name: '${storageAccount.name}/default/raw-logs'
  properties: { publicAccess: 'None' }
}

resource reportsContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-04-01' = {
  name: '${storageAccount.name}/default/ir-reports'
  properties: { publicAccess: 'None' }
}

// ---------------------------------------------------------------------------
// Azure Functions App (Python 3.11)
// ---------------------------------------------------------------------------

resource funcPlan 'Microsoft.Web/serverfarms@2023-12-01' = {
  name: funcPlanName
  location: location
  sku: { name: 'Y1', tier: 'Dynamic' }
  kind: 'functionapp'
  properties: { reserved: true }
}

resource funcApp 'Microsoft.Web/sites@2023-12-01' = {
  name: funcAppName
  location: location
  kind: 'functionapp,linux'
  identity: { type: 'SystemAssigned' }
  properties: {
    serverFarmId: funcPlan.id
    siteConfig: {
      linuxFxVersion: 'Python|3.11'
      appSettings: [
        { name: 'FUNCTIONS_EXTENSION_VERSION', value: '~4' }
        { name: 'FUNCTIONS_WORKER_RUNTIME', value: 'python' }
        { name: 'AzureWebJobsStorage', value: 'DefaultEndpointsProtocol=https;AccountName=${storageAccount.name};EndpointSuffix=core.windows.net;AccountKey=${storageAccount.listKeys().keys[0].value}' }
        { name: 'AZURE_OPENAI_ENDPOINT', value: openAi.properties.endpoint }
        { name: 'COSMOS_ENDPOINT', value: cosmos.properties.documentEndpoint }
        { name: 'AZURE_SEARCH_ENDPOINT', value: 'https://${search.name}.search.windows.net' }
        { name: 'KEY_VAULT_URI', value: keyVault.properties.vaultUri }
      ]
    }
    httpsOnly: true
  }
}

// ---------------------------------------------------------------------------
// Azure Static Web App (React SPA)
// ---------------------------------------------------------------------------

resource staticWebApp 'Microsoft.Web/staticSites@2023-12-01' = {
  name: staticWebAppName
  location: location
  sku: { name: 'Free', tier: 'Free' }
  properties: {
    buildProperties: {
      appLocation: 'frontend'
      outputLocation: 'dist'
      appBuildCommand: 'npm run build'
    }
    enterpriseGradeCdnStatus: 'Disabled'
  }
}

// ---------------------------------------------------------------------------
// Outputs
// ---------------------------------------------------------------------------

output openAiEndpoint string = openAi.properties.endpoint
output cosmosEndpoint string = cosmos.properties.documentEndpoint
output searchEndpoint string = 'https://${search.name}.search.windows.net'
output funcAppUrl string = 'https://${funcApp.properties.defaultHostName}'
output staticWebAppUrl string = 'https://${staticWebApp.properties.defaultHostname}'
output keyVaultUri string = keyVault.properties.vaultUri
output adxClusterUri string = 'https://${adxCluster.name}.${location}.kusto.windows.net'
