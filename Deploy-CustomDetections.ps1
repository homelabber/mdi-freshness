<#
.SYNOPSIS
  Creates the AD visibility-layer custom detection rules in Microsoft Defender XDR through the Microsoft Graph
  (beta) security/rules/detectionRules API.

.DESCRIPTION
  Reads detections\rules.json and the matching .kql files. Rules are created DISABLED unless -Enable
  is passed, so they can be reviewed in the Defender portal first. Existing rules are matched by their rule
  number ("AD Visibility 17", "AD Sequence 17" and the older "AD Gap 17" all count as rule 17), so renamed
  rules are not duplicated. Existing rules are skipped unless -UpdateExisting is passed, which PATCHes their
  name, query and alert template in place (their enabled/disabled state is kept unless -Enable is also passed).
  Use -WhatIf to print the request bodies without calling Graph.

  Requires the Microsoft.Graph.Authentication module and the CustomDetection.ReadWrite.All permission.

.EXAMPLE
  .\Deploy-CustomDetections.ps1 -WhatIf
  .\Deploy-CustomDetections.ps1
  .\Deploy-CustomDetections.ps1 -Enable -IncludeOptional
  .\Deploy-CustomDetections.ps1 -UpdateExisting -IncludeOptional
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$Enable,
    [switch]$IncludeOptional,
    [switch]$UpdateExisting,
    [string]$TenantId
)

$ErrorActionPreference = 'Stop'
$ruleDir = Join-Path $PSScriptRoot 'detections'
$rules = Get-Content -LiteralPath (Join-Path $ruleDir 'rules.json') -Raw | ConvertFrom-Json
$endpoint = 'https://graph.microsoft.com/beta/security/rules/detectionRules'

$selected = @($rules | Where-Object { $_.deploy -or $IncludeOptional })

function Get-RuleKey([string]$name) {
    if ($name -match '^AD (?:Visibility|Sequence|Gap) (\w+) - ') { $Matches[1].ToLowerInvariant() }
}

$existing = @{}
if (-not $WhatIfPreference) {
    if (-not (Get-MgContext)) {
        $connect = @{ Scopes = 'CustomDetection.ReadWrite.All'; NoWelcome = $true }
        if ($TenantId) { $connect.TenantId = $TenantId }
        Connect-MgGraph @connect
    }
    $uri = $endpoint
    while ($uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $uri
        foreach ($v in $page.value) {
            $key = Get-RuleKey $v.displayName
            if ($key) { $existing[$key] = $v }
        }
        $uri = $page.'@odata.nextLink'
    }
}

foreach ($rule in $selected) {
    $query = Get-Content -LiteralPath (Join-Path $ruleDir $rule.file) -Raw

    $untuned = [regex]::Matches($query, '(?m)^let\s+(\w+)\s*=\s*dynamic\(\[\]\);\s*//\s*TUNE') | ForEach-Object { $_.Groups[1].Value }
    if ($untuned) {
        Write-Warning "$($rule.displayName): placeholder list(s) still empty: $($untuned -join ', '). Edit $($rule.file) before enabling."
    }

    $ruleKey = Get-RuleKey $rule.displayName
    $current = if ($ruleKey) { $existing[$ruleKey] }
    if ($current -and -not $UpdateExisting) {
        Write-Host "SKIP (exists as '$($current.displayName)'): $($rule.displayName). Use -UpdateExisting to update it."
        continue
    }

    $assets = foreach ($a in $rule.impactedAssets) {
        @{
            '@odata.type' = if ($a.type -eq 'device') { '#microsoft.graph.security.impactedDeviceAsset' } else { '#microsoft.graph.security.impactedUserAsset' }
            identifier    = $a.identifier
        }
    }

    $body = [ordered]@{
        displayName     = $rule.displayName
        isEnabled       = [bool]$Enable
        queryCondition  = @{ queryText = $query }
        schedule        = @{ period = $rule.period }
        detectionAction = @{
            alertTemplate = @{
                title              = $rule.displayName
                description        = $rule.description
                severity           = $rule.severity
                category           = $rule.category
                recommendedActions = $rule.recommendedActions
                mitreTechniques    = @($rule.mitreTechniques)
                impactedAssets     = @($assets)
            }
            organizationalScope = $null
            responseActions     = @()
        }
    }
    if ($current -and -not $Enable) { $body.Remove('isEnabled') }
    $body = $body | ConvertTo-Json -Depth 10

    if ($current) {
        if ($PSCmdlet.ShouldProcess($current.displayName, 'Update custom detection rule')) {
            Invoke-MgGraphRequest -Method PATCH -Uri "$endpoint/$($current.id)" -Body $body -ContentType 'application/json' | Out-Null
            Write-Host "UPDATED: $($current.displayName) -> $($rule.displayName) (id $($current.id))"
        }
        continue
    }

    if ($PSCmdlet.ShouldProcess($rule.displayName, 'Create custom detection rule')) {
        $created = Invoke-MgGraphRequest -Method POST -Uri $endpoint -Body $body -ContentType 'application/json'
        Write-Host "CREATED: $($rule.displayName) (id $($created.id), enabled=$([bool]$Enable))"
    } else {
        Write-Host "---- $($rule.displayName) ----"
        Write-Host $body
    }
}
