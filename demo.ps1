# Shows one allowed request and one blocked request. Start the gateway first (see README).
$base = if ($env:SENTINEL_URL) { $env:SENTINEL_URL } else { "http://127.0.0.1:8080" }
$headers = @{ Authorization = "Bearer $env:SENTINEL_DEMO_APP_TOKEN" }

function Show-Result($label, $uri, $headers) {
  Write-Host "`n$label"
  try {
    $r = Invoke-WebRequest -Uri $uri -Headers $headers -UseBasicParsing
    Write-Host "HTTP $($r.StatusCode) $($r.Content)"
  } catch {
    Write-Host "HTTP $([int]$_.Exception.Response.StatusCode)"
  }
}

Show-Result "demo-app asks for /v1/status (allowed by policy):" "$base/proxy/v1/status" $headers
Show-Result "demo-app asks for /v1/users (not allowed by policy):" "$base/proxy/v1/users" $headers
Show-Result "No token at all:" "$base/proxy/v1/status" @{}
