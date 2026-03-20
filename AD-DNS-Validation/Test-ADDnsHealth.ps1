<#
.SYNOPSIS
    Validates DNS health for all domain controllers across an Active Directory forest.

.DESCRIPTION
    Performs client-side DNS validation (forward A, reverse PTR, SRV records) for every
    DC discovered via Get-ADDomainController. No DNS server access required — all checks
    use Resolve-DnsName from the local machine.

    Outputs a color-coded HTML report and CSV files.

.PARAMETER ForestName
    FQDN of the forest to validate. Defaults to the current forest.

.PARAMETER OutputPath
    Directory for HTML and CSV output. Defaults to the current directory.

.PARAMETER DnsServer
    Optional DNS server IP/name to direct all Resolve-DnsName queries to.

.EXAMPLE
    .\Test-ADDnsHealth.ps1
    Validates the current forest using the default DNS resolver.

.EXAMPLE
    .\Test-ADDnsHealth.ps1 -ForestName corp.contoso.com -OutputPath C:\Reports -DnsServer 10.0.0.1
#>
[CmdletBinding()]
param(
    [string]$ForestName,
    [string]$OutputPath = '.\',
    [string]$DnsServer
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region Prerequisites
if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    Write-Error "The ActiveDirectory PowerShell module (RSAT) is required but not installed."
    return
}
Import-Module ActiveDirectory -ErrorAction Stop

if (-not (Test-Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}
$OutputPath = (Resolve-Path $OutputPath).Path
#endregion

#region Helper — wrapped Resolve-DnsName
function Invoke-DnsQuery {
    param(
        [string]$Name,
        [string]$Type,
        [string]$Server
    )
    $params = @{
        Name        = $Name
        Type        = $Type
        DnsOnly     = $true
        ErrorAction = 'SilentlyContinue'
    }
    if ($Server) { $params['Server'] = $Server }
    Resolve-DnsName @params
}
#endregion

#region 1 — Forest & DC Discovery
Write-Host "Discovering forest and domain controllers..." -ForegroundColor Cyan

$forestParams = @{}
if ($ForestName) { $forestParams['Server'] = $ForestName }
$forest = Get-ADForest @forestParams
$forestRoot = $forest.RootDomain
$domains = $forest.Domains

$allDCs = [System.Collections.Generic.List[PSCustomObject]]::new()

foreach ($domain in $domains) {
    Write-Host "  Enumerating DCs in $domain"
    $dcs = Get-ADDomainController -Filter * -Server $domain
    foreach ($dc in $dcs) {
        $isPDC = $dc.OperationMasterRoles -contains 'PDCEmulator'
        $allDCs.Add([PSCustomObject]@{
            Domain       = $domain
            Name         = $dc.Name
            FQDN         = $dc.HostName
            IPv4Address  = $dc.IPv4Address
            Site         = $dc.Site
            IsGC         = $dc.IsGlobalCatalog
            IsPDC        = $isPDC
            Roles        = ($dc.OperationMasterRoles -join ', ')
        })
    }
}

Write-Host "Found $($allDCs.Count) domain controller(s) across $($domains.Count) domain(s).`n" -ForegroundColor Green
#endregion

#region 2 — Forward (A) Record Validation
Write-Host "Checking forward (A) records..." -ForegroundColor Cyan

$forwardResults = [System.Collections.Generic.List[PSCustomObject]]::new()

foreach ($dc in $allDCs) {
    $status = 'OK'
    $detail = ''

    $aRecords = Invoke-DnsQuery -Name $dc.FQDN -Type A -Server $DnsServer
    $resolvedIPs = @($aRecords | Where-Object { $_.QueryType -eq 'A' } | ForEach-Object { $_.IPAddress })

    if ($resolvedIPs.Count -eq 0) {
        $status = 'Error'
        $detail = "No A record found for $($dc.FQDN)"
    }
    elseif ($dc.IPv4Address -and $dc.IPv4Address -notin $resolvedIPs) {
        $status = 'Error'
        $detail = "AD IP $($dc.IPv4Address) not in DNS results: $($resolvedIPs -join ', ')"
    }
    else {
        $extraIPs = $resolvedIPs | Where-Object { $_ -ne $dc.IPv4Address }
        if ($extraIPs) {
            $status = 'Warning'
            $detail = "Matched $($dc.IPv4Address); extra IPs in DNS: $($extraIPs -join ', ')"
        }
        else {
            $detail = "$($dc.IPv4Address) matches"
        }
    }

    $forwardResults.Add([PSCustomObject]@{
        FQDN   = $dc.FQDN
        Status = $status
        Detail = $detail
    })
}
#endregion

#region 3 — Reverse (PTR) Record Validation
Write-Host "Checking reverse (PTR) records..." -ForegroundColor Cyan

$reverseResults = [System.Collections.Generic.List[PSCustomObject]]::new()

foreach ($dc in $allDCs) {
    $status = 'OK'
    $detail = ''

    if (-not $dc.IPv4Address) {
        $status = 'Warning'
        $detail = 'No IPv4 address registered in AD; skipping PTR check'
        $reverseResults.Add([PSCustomObject]@{ FQDN = $dc.FQDN; Status = $status; Detail = $detail })
        continue
    }

    $ptrRecords = Invoke-DnsQuery -Name $dc.IPv4Address -Type PTR -Server $DnsServer
    $resolvedNames = @($ptrRecords | Where-Object { $_.QueryType -eq 'PTR' } | ForEach-Object { $_.NameHost.TrimEnd('.') })

    if ($resolvedNames.Count -eq 0) {
        $status = 'Error'
        $detail = "No PTR record for $($dc.IPv4Address)"
    }
    elseif ($dc.FQDN -notin $resolvedNames) {
        $status = 'Error'
        $detail = "PTR points to '$($resolvedNames -join ', ')' instead of '$($dc.FQDN)'"
    }
    else {
        $extras = $resolvedNames | Where-Object { $_ -ne $dc.FQDN }
        if ($extras) {
            $status = 'Warning'
            $detail = "Matched; extra PTR names: $($extras -join ', ')"
        }
        else {
            $detail = "PTR -> $($dc.FQDN)"
        }
    }

    $reverseResults.Add([PSCustomObject]@{ FQDN = $dc.FQDN; Status = $status; Detail = $detail })
}
#endregion

#region 4 — SRV Record Validation
Write-Host "Checking SRV records..." -ForegroundColor Cyan

$srvResults     = [System.Collections.Generic.List[PSCustomObject]]::new()
$srvDetailRows  = [System.Collections.Generic.List[PSCustomObject]]::new()

# Build the set of SRV queries to run per domain
function Get-SrvQueries {
    param(
        [string]$Domain,
        [string]$ForestRoot,
        [string]$Site,
        [bool]$IsGC,
        [bool]$IsPDC
    )
    $queries = [System.Collections.Generic.List[PSCustomObject]]::new()

    # Domain-wide
    $queries.Add([PSCustomObject]@{ Query = "_ldap._tcp.$Domain";                      Scope = 'Domain'; Applies = 'AllDCs' })
    $queries.Add([PSCustomObject]@{ Query = "_kerberos._tcp.$Domain";                   Scope = 'Domain'; Applies = 'AllDCs' })
    $queries.Add([PSCustomObject]@{ Query = "_ldap._tcp.dc._msdcs.$Domain";             Scope = 'Domain'; Applies = 'AllDCs' })
    $queries.Add([PSCustomObject]@{ Query = "_kerberos._tcp.dc._msdcs.$Domain";         Scope = 'Domain'; Applies = 'AllDCs' })
    $queries.Add([PSCustomObject]@{ Query = "_kpasswd._tcp.$Domain";                    Scope = 'Domain'; Applies = 'AllDCs' })

    # Site-specific
    if ($Site) {
        $queries.Add([PSCustomObject]@{ Query = "_ldap._tcp.$Site._sites.$Domain";      Scope = 'Site';   Applies = 'AllDCs' })
        $queries.Add([PSCustomObject]@{ Query = "_kerberos._tcp.$Site._sites.$Domain";  Scope = 'Site';   Applies = 'AllDCs' })
    }

    # GC records (only applies to GC-enabled DCs)
    if ($IsGC) {
        $queries.Add([PSCustomObject]@{ Query = "_gc._tcp.$ForestRoot";                         Scope = 'Forest'; Applies = 'GC' })
        $queries.Add([PSCustomObject]@{ Query = "_ldap._tcp.gc._msdcs.$ForestRoot";             Scope = 'Forest'; Applies = 'GC' })
        if ($Site) {
            $queries.Add([PSCustomObject]@{ Query = "_gc._tcp.$Site._sites.$ForestRoot";        Scope = 'Site';   Applies = 'GC' })
        }
    }

    # PDC emulator
    if ($IsPDC) {
        $queries.Add([PSCustomObject]@{ Query = "_ldap._tcp.pdc._msdcs.$Domain";        Scope = 'Domain'; Applies = 'PDC' })
    }

    return $queries
}

# Cache SRV lookups so we don't repeat the same query
$srvCache = @{}

foreach ($dc in $allDCs) {
    $queries = Get-SrvQueries -Domain $dc.Domain -ForestRoot $forestRoot -Site $dc.Site -IsGC $dc.IsGC -IsPDC $dc.IsPDC

    $missing  = [System.Collections.Generic.List[string]]::new()
    $present  = [System.Collections.Generic.List[string]]::new()

    foreach ($q in $queries) {
        $queryName = $q.Query

        if (-not $srvCache.ContainsKey($queryName)) {
            $srvRecords = Invoke-DnsQuery -Name $queryName -Type SRV -Server $DnsServer
            $targets = @($srvRecords | Where-Object { $_.QueryType -eq 'SRV' } | ForEach-Object { $_.NameTarget.TrimEnd('.') })
            $srvCache[$queryName] = $targets
        }

        $targets = $srvCache[$queryName]

        $found = $targets | Where-Object { $_ -eq $dc.FQDN }

        $srvDetailRows.Add([PSCustomObject]@{
            FQDN      = $dc.FQDN
            Domain    = $dc.Domain
            SRVQuery  = $queryName
            Scope     = $q.Scope
            Applies   = $q.Applies
            Published = [bool]$found
        })

        if ($found) { $present.Add($queryName) } else { $missing.Add($queryName) }
    }

    $status = 'OK'
    $detail = ''
    if ($missing.Count -gt 0 -and $present.Count -eq 0) {
        $status = 'Error'
        $detail = "Missing from ALL $($queries.Count) SRV records"
    }
    elseif ($missing.Count -gt 0) {
        $status = 'Warning'
        $detail = "Missing from $($missing.Count)/$($queries.Count): $($missing -join '; ')"
    }
    else {
        $detail = "Published in all $($present.Count) expected SRV records"
    }

    $srvResults.Add([PSCustomObject]@{ FQDN = $dc.FQDN; Status = $status; Detail = $detail })
}

# Detect stale/extra SRV entries (hostnames not matching any known DC)
$knownFQDNs = $allDCs | ForEach-Object { $_.FQDN }
$staleSrvEntries = [System.Collections.Generic.List[PSCustomObject]]::new()

foreach ($queryName in $srvCache.Keys) {
    foreach ($target in $srvCache[$queryName]) {
        if ($target -notin $knownFQDNs) {
            $staleSrvEntries.Add([PSCustomObject]@{
                SRVQuery = $queryName
                Target   = $target
                Issue    = 'Stale/unknown — not a current DC'
            })
        }
    }
}
#endregion

#region 5 — Aggregate Results
Write-Host "`nAggregating results..." -ForegroundColor Cyan

$consolidated = [System.Collections.Generic.List[PSCustomObject]]::new()

foreach ($dc in $allDCs) {
    $fwd = $forwardResults  | Where-Object { $_.FQDN -eq $dc.FQDN }
    $rev = $reverseResults  | Where-Object { $_.FQDN -eq $dc.FQDN }
    $srv = $srvResults      | Where-Object { $_.FQDN -eq $dc.FQDN }

    $statuses = @($fwd.Status, $rev.Status, $srv.Status)
    if ('Error' -in $statuses) { $overall = 'Error' }
    elseif ('Warning' -in $statuses) { $overall = 'Warning' }
    else { $overall = 'OK' }

    $consolidated.Add([PSCustomObject]@{
        Domain              = $dc.Domain
        DCName              = $dc.Name
        FQDN                = $dc.FQDN
        IPv4Address         = $dc.IPv4Address
        Site                = $dc.Site
        IsGC                = $dc.IsGC
        IsPDC               = $dc.IsPDC
        Roles               = $dc.Roles
        ForwardLookupStatus = $fwd.Status
        ForwardLookupDetail = $fwd.Detail
        ReverseLookupStatus = $rev.Status
        ReverseLookupDetail = $rev.Detail
        SRVRecordStatus     = $srv.Status
        SRVRecordDetail     = $srv.Detail
        OverallStatus       = $overall
    })
}

$totalDCs  = $consolidated.Count
$errorDCs  = ($consolidated | Where-Object { $_.OverallStatus -eq 'Error' }).Count
$warnDCs   = ($consolidated | Where-Object { $_.OverallStatus -eq 'Warning' }).Count
$okDCs     = ($consolidated | Where-Object { $_.OverallStatus -eq 'OK' }).Count
#endregion

#region 6 — HTML Report
Write-Host "Generating HTML report..." -ForegroundColor Cyan

$timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
$htmlFile  = Join-Path $OutputPath "ADDnsHealth_$(Get-Date -Format 'yyyyMMdd_HHmmss').html"

function Get-StatusColor {
    param([string]$Status)
    switch ($Status) {
        'OK'      { '#d4edda' }
        'Warning' { '#fff3cd' }
        'Error'   { '#f8d7da' }
        default   { '#ffffff' }
    }
}

$htmlBuilder = [System.Text.StringBuilder]::new()
[void]$htmlBuilder.Append(@"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>AD DNS Health Report — $forestRoot</title>
<style>
  body { font-family: Segoe UI, Calibri, Arial, sans-serif; margin: 20px; background: #f5f5f5; color: #333; }
  h1 { color: #0078d4; }
  h2 { color: #333; border-bottom: 2px solid #0078d4; padding-bottom: 4px; }
  h3 { color: #555; }
  .summary-box { display: flex; gap: 16px; margin-bottom: 24px; }
  .summary-card { padding: 16px 24px; border-radius: 8px; text-align: center; min-width: 120px; }
  .summary-card .count { font-size: 2em; font-weight: bold; }
  .card-ok    { background: #d4edda; color: #155724; }
  .card-warn  { background: #fff3cd; color: #856404; }
  .card-error { background: #f8d7da; color: #721c24; }
  .card-total { background: #d1ecf1; color: #0c5460; }
  table { border-collapse: collapse; width: 100%; margin-bottom: 24px; }
  th { background: #0078d4; color: #fff; padding: 8px 10px; text-align: left; font-size: 0.9em; }
  td { padding: 6px 10px; border-bottom: 1px solid #ddd; font-size: 0.85em; }
  tr:hover td { background: #e8f0fe !important; }
  .stale-table th { background: #c0392b; }
  .meta { color: #888; font-size: 0.85em; margin-bottom: 16px; }
</style>
</head>
<body>
<h1>AD DNS Health Report</h1>
<p class="meta">Forest: <strong>$forestRoot</strong> &mdash; Generated: $timestamp</p>

<div class="summary-box">
  <div class="summary-card card-total"><div class="count">$totalDCs</div>Total DCs</div>
  <div class="summary-card card-ok"><div class="count">$okDCs</div>Healthy</div>
  <div class="summary-card card-warn"><div class="count">$warnDCs</div>Warnings</div>
  <div class="summary-card card-error"><div class="count">$errorDCs</div>Errors</div>
</div>
"@)

# Problem summary table
$fwdErrors   = ($forwardResults | Where-Object { $_.Status -eq 'Error' }).Count
$fwdWarnings = ($forwardResults | Where-Object { $_.Status -eq 'Warning' }).Count
$revErrors   = ($reverseResults | Where-Object { $_.Status -eq 'Error' }).Count
$revWarnings = ($reverseResults | Where-Object { $_.Status -eq 'Warning' }).Count
$srvErrors   = ($srvResults     | Where-Object { $_.Status -eq 'Error' }).Count
$srvWarnings = ($srvResults     | Where-Object { $_.Status -eq 'Warning' }).Count
$staleCount  = $staleSrvEntries.Count

[void]$htmlBuilder.Append(@"
<h2>Problem Summary</h2>
<table>
<tr><th>Check</th><th>Errors</th><th>Warnings</th></tr>
<tr><td>Forward (A) Records</td><td>$fwdErrors</td><td>$fwdWarnings</td></tr>
<tr><td>Reverse (PTR) Records</td><td>$revErrors</td><td>$revWarnings</td></tr>
<tr><td>SRV Records</td><td>$srvErrors</td><td>$srvWarnings</td></tr>
<tr><td>Stale SRV Entries</td><td>$staleCount</td><td>0</td></tr>
</table>
"@)

# Per-domain detail tables
foreach ($domain in $domains) {
    $domainDCs = $consolidated | Where-Object { $_.Domain -eq $domain } | Sort-Object DCName

    [void]$htmlBuilder.Append("<h2>$domain</h2>")
    [void]$htmlBuilder.Append(@"
<table>
<tr>
  <th>DC</th><th>IP</th><th>Site</th><th>GC</th><th>PDC</th>
  <th>Forward (A)</th><th>Reverse (PTR)</th><th>SRV</th><th>Overall</th>
</tr>
"@)

    foreach ($row in $domainDCs) {
        $bgOverall = Get-StatusColor $row.OverallStatus
        $bgFwd     = Get-StatusColor $row.ForwardLookupStatus
        $bgRev     = Get-StatusColor $row.ReverseLookupStatus
        $bgSrv     = Get-StatusColor $row.SRVRecordStatus

        [void]$htmlBuilder.Append(@"
<tr>
  <td><strong>$($row.DCName)</strong><br/><small>$($row.FQDN)</small></td>
  <td>$($row.IPv4Address)</td>
  <td>$($row.Site)</td>
  <td>$($row.IsGC)</td>
  <td>$($row.IsPDC)</td>
  <td style="background:$bgFwd" title="$([System.Web.HttpUtility]::HtmlAttributeEncode($row.ForwardLookupDetail))">$($row.ForwardLookupStatus)</td>
  <td style="background:$bgRev" title="$([System.Web.HttpUtility]::HtmlAttributeEncode($row.ReverseLookupDetail))">$($row.ReverseLookupStatus)</td>
  <td style="background:$bgSrv" title="$([System.Web.HttpUtility]::HtmlAttributeEncode($row.SRVRecordDetail))">$($row.SRVRecordStatus)</td>
  <td style="background:$bgOverall"><strong>$($row.OverallStatus)</strong></td>
</tr>
"@)
    }

    [void]$htmlBuilder.Append('</table>')

    # Expanded detail for DCs with issues
    $issueDCs = $domainDCs | Where-Object { $_.OverallStatus -ne 'OK' }
    if ($issueDCs) {
        [void]$htmlBuilder.Append("<h3>Details — $domain</h3>")
        [void]$htmlBuilder.Append(@"
<table>
<tr><th>DC</th><th>Check</th><th>Status</th><th>Detail</th></tr>
"@)
        foreach ($row in $issueDCs) {
            foreach ($check in @(
                @{ Name = 'Forward (A)';   Status = $row.ForwardLookupStatus; Detail = $row.ForwardLookupDetail },
                @{ Name = 'Reverse (PTR)'; Status = $row.ReverseLookupStatus; Detail = $row.ReverseLookupDetail },
                @{ Name = 'SRV';           Status = $row.SRVRecordStatus;     Detail = $row.SRVRecordDetail }
            )) {
                if ($check.Status -ne 'OK') {
                    $bg = Get-StatusColor $check.Status
                    [void]$htmlBuilder.Append(@"
<tr>
  <td>$($row.DCName)</td>
  <td>$($check.Name)</td>
  <td style="background:$bg">$($check.Status)</td>
  <td>$([System.Web.HttpUtility]::HtmlEncode($check.Detail))</td>
</tr>
"@)
                }
            }
        }
        [void]$htmlBuilder.Append('</table>')
    }
}

# Stale SRV entries
if ($staleSrvEntries.Count -gt 0) {
    [void]$htmlBuilder.Append(@"
<h2>Stale / Unknown SRV Entries</h2>
<p>These SRV records reference hostnames that do not match any current domain controller.</p>
<table class="stale-table">
<tr><th>SRV Record</th><th>Target Host</th><th>Issue</th></tr>
"@)
    foreach ($entry in $staleSrvEntries) {
        [void]$htmlBuilder.Append(@"
<tr>
  <td>$($entry.SRVQuery)</td>
  <td>$($entry.Target)</td>
  <td>$($entry.Issue)</td>
</tr>
"@)
    }
    [void]$htmlBuilder.Append('</table>')
}

[void]$htmlBuilder.Append('</body></html>')

$htmlBuilder.ToString() | Out-File -FilePath $htmlFile -Encoding UTF8
Write-Host "  HTML report: $htmlFile" -ForegroundColor Green
#endregion

#region 7 — CSV Export
Write-Host "Generating CSV files..." -ForegroundColor Cyan

$csvFile = Join-Path $OutputPath "ADDnsHealth_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
$consolidated | Export-Csv -Path $csvFile -NoTypeInformation -Encoding UTF8
Write-Host "  DC results CSV: $csvFile" -ForegroundColor Green

$srvCsvFile = Join-Path $OutputPath "ADDnsHealth_SRVDetail_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
$srvDetailRows | Export-Csv -Path $srvCsvFile -NoTypeInformation -Encoding UTF8
Write-Host "  SRV detail CSV: $srvCsvFile" -ForegroundColor Green

if ($staleSrvEntries.Count -gt 0) {
    $staleCsvFile = Join-Path $OutputPath "ADDnsHealth_StaleSRV_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
    $staleSrvEntries | Export-Csv -Path $staleCsvFile -NoTypeInformation -Encoding UTF8
    Write-Host "  Stale SRV CSV: $staleCsvFile" -ForegroundColor Green
}
#endregion

#region 8 — Console Summary
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "  AD DNS Health Summary — $forestRoot" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  Total DCs:  $totalDCs"
Write-Host "  Healthy:    $okDCs" -ForegroundColor Green
Write-Host "  Warnings:   $warnDCs" -ForegroundColor Yellow
Write-Host "  Errors:     $errorDCs" -ForegroundColor Red

if ($staleSrvEntries.Count -gt 0) {
    Write-Host "  Stale SRV:  $($staleSrvEntries.Count)" -ForegroundColor Red
}

Write-Host "========================================`n" -ForegroundColor Cyan

if ($errorDCs -gt 0) {
    Write-Host "ACTION REQUIRED: $errorDCs DC(s) have DNS errors that should be investigated." -ForegroundColor Red
}
#endregion
