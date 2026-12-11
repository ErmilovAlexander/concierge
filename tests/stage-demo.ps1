param(
    [Parameter(Mandatory)] [string] $Kubeconfig,
    [Parameter(Mandatory)] [string] $Namespace,
    [Parameter(Mandatory)] [string] $BinaryPath,
    [Parameter(Mandatory)] [string] $DexHashPath,
    [switch] $WorkloadLab
)
$ErrorActionPreference = 'Stop'
$env:KUBECONFIG = (Resolve-Path -LiteralPath $Kubeconfig).Path
$binary = (Resolve-Path -LiteralPath $BinaryPath).Path
$hashPath = (Resolve-Path -LiteralPath $DexHashPath).Path
$sha = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()
$subject = [Convert]::ToBase64String([byte[]](
    @(10, 14) + [Text.Encoding]::ASCII.GetBytes('demo-admin-214') +
    @(18, 5) + [Text.Encoding]::ASCII.GetBytes('local')
)).TrimEnd('=').Replace('+', '-').Replace('/', '_')

function Apply-Manifest([string] $manifest) {
    $manifest | kubectl --namespace $Namespace apply --server-side -f -
    if ($LASTEXITCODE -ne 0) { throw 'Kubernetes apply failed' }
}

$salt = [IO.File]::ReadAllText($hashPath).Trim()
if ($salt -cnotmatch '^\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}$') { throw 'Expected bcrypt password hash' }
$secret = @{
    apiVersion = 'v1'
    kind = 'Secret'
    metadata = @{ name = 'manager-demo-dex-auth' }
    stringData = @{ 'password-hash' = $salt }
}
Apply-Manifest ($secret | ConvertTo-Json -Depth 7 -Compress)
$memory = [IO.MemoryStream]::new()
$gzip = [IO.Compression.GZipStream]::new($memory, [IO.Compression.CompressionLevel]::Optimal, $true)
$inputStream = [IO.File]::OpenRead($binary)
try { $inputStream.CopyTo($gzip) }
finally { $gzip.Dispose(); $inputStream.Dispose() }
$archive = $memory.ToArray()
$memory.Dispose()
$projections = [System.Collections.Generic.List[string]]::new()
$chunkSize = 700000
for ($offset = 0; $offset -lt $archive.Length; $offset += $chunkSize) {
    $part = 'part-{0:D3}' -f [int]($offset / $chunkSize)
    $name = 'manager-demo-' + $sha.Substring(0, 8) + '-' + $part
    $encoded = [Convert]::ToBase64String($archive, $offset, [Math]::Min($chunkSize, $archive.Length - $offset))
    $map = @{
        apiVersion = 'v1'
        kind = 'ConfigMap'
        metadata = @{ name = $name; labels = @{ app = 'secret-manager-demo' } }
        binaryData = @{ $part = $encoded }
        immutable = $true
    }
    Apply-Manifest ($map | ConvertTo-Json -Depth 7 -Compress)
    $projections.Add("              - configMap: {name: $name}")
}
$template = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'demo214-deployment.yaml') -Raw
if ($WorkloadLab) {
    if ($Namespace -cnotmatch '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$') { throw 'Invalid lab namespace' }
    $lab = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'workload-lab.yaml') -Raw
    Apply-Manifest ($lab.Replace('__LAB_NAMESPACE__', $Namespace))
    $template = $template.Replace('automountServiceAccountToken: false', "serviceAccountName: concierge-workload-lab`n      automountServiceAccountToken: true").
        Replace('https://localhost:8443', 'https://localhost:18443').
        Replace(':5556', ':15556').
        Replace('containerPort: 5556', 'containerPort: 15556').
        Replace('            - {name: ENCRYPTION_SUITE', "            - {name: KUBERNETES_AUDIENCE, value: secret-manager}`n            - {name: KUBERNETES_NAMESPACE_DISCOVERY, value: 'true'}`n            - {name: ENCRYPTION_SUITE")
}
Apply-Manifest ($template.Replace('__PAYLOAD_SOURCES__', ($projections -join "`n")).Replace('__BINARY_SHA__', $sha).Replace('__DEMO_SUBJECT__', $subject))
