# Performance & Spike Testing (Grafana k6 via Docker — Zero Local Install)

This folder provides load and spike tests powered by **Grafana k6** running inside Docker — no desktop software like Apache JMeter needs to be installed.

## Can k6 Simulate Simultaneous Multi-Machine Spikes Like Apache JMeter?

**Yes — both on a single machine and across multiple machines:**

1. **Single-Host High Concurrency (Go Goroutines vs JMeter Java Threads):**
   - Unlike Apache JMeter (which spawns heavy JVM threads), k6 is built in Go and can easily drive **hundreds to thousands of simultaneous Virtual Users (VUs)** from a single laptop or CI runner.
   - `spike-test.js` ramps abruptly from `10` → `PEAK_VUS` (default `200`, configurable) in 10 seconds to hit WebFlux, Redis Lua rate limiting, L1 Caffeine cache, Resilience4j Circuit Breaker, and Kafka bulk ingestion with simultaneous bursts.
   - Each VU rotates a distinct `X-Forwarded-For` header to simulate distinct client IP addresses.
2. **True Multi-Machine Distributed Spikes (Kubernetes `k6-operator`):**
   - When you need tens of thousands of concurrent users from multiple physical/cloud nodes (the equivalent of JMeter Master/Slave distributed mode), apply `perf/k6-distributed-k8s.yaml` with `parallelism: 4` (or higher). `k6-operator` automatically shards VUs across multiple Kubernetes nodes and aggregates metrics into Prometheus/Grafana.

---

## Quick Start (PowerShell / Docker)

Start the local stack first:
```powershell
docker compose up -d
```

### 1. Run Sudden Spike Test (200 simultaneous VUs)
```powershell
.\perf\run-k6.ps1 -Scenario spike -PeakVus 200
```

### 2. Run Spike Test with Authenticated User + Live Prometheus/Grafana Streaming
Prometheus in `docker-compose.yml` is already started with `--web.enable-remote-write-receiver`:
```powershell
.\perf\run-k6.ps1 `
  -Scenario spike `
  -PeakVus 300 `
  -Username "JohnDoe" `
  -Password "<password>" `
  -PrometheusRemoteWrite
```
Then open Grafana at `http://localhost:3000` to watch real-time HTTP p95/p99 latency, Resilience4j Circuit Breaker state, R2DBC query times, and Redis cache hit rates under spike load.

### 3. Run Sustained Arrival-Rate Load Test (100 req/s for 2 minutes)
```powershell
.\perf\run-k6.ps1 -Scenario load -TargetRps 100 -Duration 2m -PrometheusRemoteWrite
```

### 4. Distributed Multi-Node Spike Test on Kubernetes
```powershell
kubectl create configmap iam-k6-spike-script --from-file=spike-test.js=perf/spike-test.js --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f perf/k6-distributed-k8s.yaml
```
