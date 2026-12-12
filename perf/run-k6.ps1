param(
    [ValidateSet("spike", "load")]
    [string]$Scenario = "spike",
    [string]$BaseUrl = "http://host.docker.internal:8080",
    [int]$PeakVus = 200,
    [int]$TargetRps = 100,
    [string]$Duration = "2m",
    [string]$Username = "",
    [string]$Password = "",
    [string]$AdminToken = "",
    [switch]$PrometheusRemoteWrite
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ScriptFile = if ($Scenario -eq "spike") { "spike-test.js" } else { "load-test.js" }

$DockerArgs = @(
    "run", "--rm", "-i",
    "--add-host=host.docker.internal:host-gateway",
    "-v", "${ScriptDir}:/scripts:ro",
    "-e", "BASE_URL=$BaseUrl",
    "-e", "PEAK_VUS=$PeakVus",
    "-e", "TARGET_RPS=$TargetRps",
    "-e", "DURATION=$Duration",
    "-e", "TEST_USERNAME=$Username",
    "-e", "TEST_PASSWORD=$Password",
    "-e", "ADMIN_TOKEN=$AdminToken"
)

if ($PrometheusRemoteWrite) {
    $DockerArgs += @("-e", "K6_PROMETHEUS_RW_SERVER_URL=http://host.docker.internal:9090/api/v1/write")
    $DockerArgs += @("grafana/k6:latest", "run", "-o", "experimental-prometheus-rw", "/scripts/$ScriptFile")
} else {
    $DockerArgs += @("grafana/k6:latest", "run", "/scripts/$ScriptFile")
}

Write-Host "Running k6 ($Scenario) via Docker against $BaseUrl ..." -ForegroundColor Cyan
& docker @DockerArgs
exit $LASTEXITCODE
