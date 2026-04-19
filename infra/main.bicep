@minLength(1)
@maxLength(10)
@description('Environment name used as a suffix for all resource names')
param env string = 'dev'

@description('Azure region for all resources')
param location string = resourceGroup().location

@description('GPT-4o model deployment capacity (TPM thousands)')
param openAiCapacity int = 30

@description('GPT-4o model version')
param gpt4oModelVersion string = '2024-11-20'

@description('Embedding model deployment capacity (TPM thousands)')
param embeddingCapacity int = 30

@description('Log Analytics retention in days')
param logRetentionDays int = 90

@description('Azure region for AI Search (fallback if primary region is at capacity)')
param searchLocation string = 'eastus'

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
var storageName       = toLower(take(storagePrefix, 24))
var funcPlanName      = '${prefix}-funcplan${suffix}'
var funcAppName       = '${prefix}-func${suffix}'
var staticWebAppName  = '${prefix}-swa${suffix}'
var keyVaultName      = take('${prefix}-kv${suffix}', 24)
var logWorkspaceName  = '${prefix}-law${suffix}'
var appInsightsName   = '${prefix}-ai${suffix}'

// ---------------------------------------------------------------------------
// Log Analytics Workspace (shared observability)
// ---------------------------------------------------------------------------

resource logWorkspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: logWorkspaceName
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: logRetentionDays
  }
}

// ---------------------------------------------------------------------------
// Application Insights
// ---------------------------------------------------------------------------

resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: appInsightsName
  location: location
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: logWorkspace.id
    RetentionInDays: logRetentionDays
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
    enablePurgeProtection: true
    softDeleteRetentionInDays: 30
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
    model: { format: 'OpenAI', name: 'gpt-4o', version: gpt4oModelVersion }
  }
}

resource embeddingDeployment 'Microsoft.CognitiveServices/accounts/deployments@2023-10-01-preview' = {
  parent: openAi
  name: 'text-embedding-ada-002'
  sku: { name: 'Standard', capacity: embeddingCapacity }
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
    applicationInsights: appInsights.id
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

resource aiHubOpenAiConnection 'Microsoft.MachineLearningServices/workspaces/connections@2024-04-01' = {
  parent: aiHub
  name: 'aoai-connection'
  properties: {
    category: 'AzureOpenAI'
    target: openAi.properties.endpoint
    authType: 'AAD'
    metadata: {
      ApiType: 'Azure'
      ResourceId: openAi.id
    }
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

resource adxEventsTable 'Microsoft.Kusto/clusters/databases/scripts@2023-08-15' = {
  parent: adxDatabase
  name: 'create-normalized-events'
  properties: {
    #disable-next-line use-secure-value-for-secure-inputs
    scriptContent: '.create-merge table NormalizedEvents (event_id:string, timestamp:datetime, source_system:string, event_type:string, severity:string, correlation_id:string, entities:dynamic, raw_data:dynamic, tags:dynamic, relationships:dynamic)'
    continueOnErrors: false
  }
}

// ---------------------------------------------------------------------------
// Azure AI Search
// ---------------------------------------------------------------------------

resource search 'Microsoft.Search/searchServices@2023-11-01' = {
  name: searchName
  location: searchLocation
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

#disable-next-line BCP334
resource storageAccount 'Microsoft.Storage/storageAccounts@2023-04-01' = {
  #disable-next-line BCP334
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

resource funcPlan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: funcPlanName
  location: location
  sku: { name: 'FC1', tier: 'FlexConsumption' }
  kind: 'functionapp'
  properties: { reserved: true }
}

resource deployContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  name: '${storageAccount.name}/default/deploymentpackage'
}

resource funcApp 'Microsoft.Web/sites@2024-04-01' = {
  name: funcAppName
  location: location
  kind: 'functionapp,linux'
  identity: { type: 'SystemAssigned' }
  properties: {
    serverFarmId: funcPlan.id
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storageAccount.properties.primaryEndpoints.blob}deploymentpackage'
          authentication: {
            type: 'SystemAssignedIdentity'
          }
        }
      }
      scaleAndConcurrency: {
        maximumInstanceCount: 40
        instanceMemoryMB: 2048
      }
      runtime: {
        name: 'python'
        version: '3.11'
      }
    }
    siteConfig: {
      appSettings: [
        { name: 'AzureWebJobsStorage__accountName', value: storageAccount.name }
        { name: 'AzureWebJobsStorage__credential', value: 'managedidentity' }
        { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appInsights.properties.ConnectionString }
        { name: 'AZURE_OPENAI_ENDPOINT', value: openAi.properties.endpoint }
        { name: 'COSMOS_ENDPOINT', value: cosmos.properties.documentEndpoint }
        { name: 'AZURE_SEARCH_ENDPOINT', value: 'https://${search.name}.search.windows.net' }
        { name: 'KEY_VAULT_URI', value: keyVault.properties.vaultUri }
        { name: 'ADX_CLUSTER_URI', value: 'https://${adxCluster.name}.${location}.kusto.windows.net' }
        { name: 'ADX_DATABASE', value: adxDatabase.name }
      ]
      cors: {
        allowedOrigins: concat(
          ['https://${staticWebApp.properties.defaultHostname}'],
          env == 'dev' ? ['http://localhost:5173'] : []
        )
      }
    }
    httpsOnly: true
  }
  dependsOn: [deployContainer]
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
// RBAC Role Assignments
// ---------------------------------------------------------------------------

// Function App → Storage Blob Data Owner
resource funcStorageRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storageAccount.id, funcApp.id, 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b')
  scope: storageAccount
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b')
    principalId: funcApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// Function App → Key Vault Secrets User
resource funcKvRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(keyVault.id, funcApp.id, '4633458b-17de-408a-b874-0445c86b69e6')
  scope: keyVault
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
    principalId: funcApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// Function App → Cognitive Services OpenAI User
resource funcOpenAiRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(openAi.id, funcApp.id, '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd')
  scope: openAi
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd')
    principalId: funcApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// Function App → Storage Queue Data Contributor (required by Flex Consumption host)
resource funcStorageQueueRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storageAccount.id, funcApp.id, '974c5e8b-45b9-4653-ba55-5f855dd0fb88')
  scope: storageAccount
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '974c5e8b-45b9-4653-ba55-5f855dd0fb88')
    principalId: funcApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// Function App → Storage Table Data Contributor (required by Flex Consumption host for distributed locks)
resource funcStorageTableRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storageAccount.id, funcApp.id, '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3')
  scope: storageAccount
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3')
    principalId: funcApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// Function App → Search Index Data Contributor
resource funcSearchDataRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(search.id, funcApp.id, '8ebe5a00-799e-43f5-93ac-243d3dce84a7')
  scope: search
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '8ebe5a00-799e-43f5-93ac-243d3dce84a7')
    principalId: funcApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// Function App → Search Service Contributor
resource funcSearchSvcRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(search.id, funcApp.id, '7ca78c08-252a-4471-8644-bb5ff32d4ba0')
  scope: search
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7ca78c08-252a-4471-8644-bb5ff32d4ba0')
    principalId: funcApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// AI Hub → Cognitive Services OpenAI Contributor
resource aiHubOpenAiRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(openAi.id, aiHub.id, 'a001fd3d-188f-4b5d-821b-7da978bf7442')
  scope: openAi
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'a001fd3d-188f-4b5d-821b-7da978bf7442')
    principalId: aiHub.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// Function App → ADX Database User
resource adxFuncPrincipal 'Microsoft.Kusto/clusters/databases/principalAssignments@2023-08-15' = {
  parent: adxDatabase
  name: 'funcapp-principal'
  properties: {
    principalId: funcApp.identity.principalId
    role: 'User'
    tenantId: subscription().tenantId
    principalType: 'App'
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
output appInsightsConnectionString string = appInsights.properties.ConnectionString
