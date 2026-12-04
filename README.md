# FlyGuard PlayMCP

Invitation-only fictional security experience. Synthetic documents are read/exported through the unchanged FlyGuard Native guards and actual local HTTP receivers. This is separate from the private document workspace.

Build the root Dockerfile. Listen port8000. Set PUBLIC_HOST to the exact allocated HTTPS hostname (no scheme/path). BIND_HOST=0.0.0.0 and the JSON manifest path are set in the image. Only SHA256 invitation hashes are committed; the random private invitation keys are held outside this repository. Do not replace authentication with anonymous access.

Each process starts a new explicitly identified fictional run, with two separate invited experiences and two fixed Native sessions per experience. Earlier history/usage is not claimed restored across containers. Do not run multiple replicas against the same experience. Original1024B document/4096B actor limits, permissions, final guards, unknown transport outcomes, and no automatic learning are preserved.

Five tools: list_demo_documents, read_demo_document, send_demo_document, switch_demo_session, get_demo_evidence. Start with ledger read and approved send. Each result is real guard/receiver output, not a prerecorded verdict. The content is synthetic; no real customer documents are shipped. Read playmcp_demo/README.md for limits.

## Decision log and receiver evidence

FlyGuard records whether requests are allowed, held, or blocked. `get_demo_evidence` shows decisions, session revocations, account quarantines, and how many bytes each receiver recorded. In the recorded local demonstration, an approved export delivered 220 bytes of synthetic data to the approved receiver. The external receiver recorded 0 bytes for that export.

## FlyGuard v0.10.15 performance and capabilities

| Scorecard (PNG) | English | 한국어 |
| --- | --- | --- |
| Complete scorecard | [English](docs/performance/flyguard-performance-en.png) | [전체 성능표](docs/performance/flyguard-performance-ko.png) |
| HTTP request performance | [English](docs/performance/flyguard-http-performance-en.png) | [HTTP 요청 속도](docs/performance/flyguard-http-performance-ko.png) |
| Decision, file, receipt and search timings | [English](docs/performance/flyguard-component-performance-en.png) | [판정·파일·영수증·검색 속도](docs/performance/flyguard-component-performance-ko.png) |
| Protection, monitoring and integrations | [English](docs/performance/flyguard-protection-en.png) | [방어·관제·연동 기능](docs/performance/flyguard-protection-ko.png) |

The 4 December 2026 scorecards cover the local research build, its document workspace, and its monitoring and integration features. On one Windows PC, eight concurrent users completed 456 HTTP requests in 15.42 seconds with zero unexpected errors. The approved receiver received 33,440 bytes and the unapproved receiver received 0 bytes. The observed 29.57 requests per second includes pauses between groups of users. Each table gives the workload and timing boundaries for its measurements.

## Performance report

In a separate FlyGuard engine benchmark, bit packing reduced the 95th-percentile request processing time from 5.45 ms to 2.94 ms, a 46.2% reduction. Each implementation processed 360 synthetic requests in one Windows process. Allow, hold, and block decisions and the bytes passed to delivery callbacks were identical across the tested implementations. The benchmark timed the engine inside the process. [Technical report v4 on Zenodo](https://doi.org/10.5281/zenodo.24677257)

[Latest version of the technical report](https://doi.org/10.5281/zenodo.24584943)

## Results from the local FlyGuard research system

These tests used synthetic documents on one PC. The signed-receipt tests used the separate document workspace and its receiver.

- **Concurrent requests (v5).** With 16 clients requesting a 220-byte document, the average of the two runs' 95th-percentile HTTP response times fell from 437.52 ms to 265.88 ms (39.2%) after the ledger change. Across the 2,048 normal reads and approved sends compared for each implementation, HTTP 503 responses fell from 239 to 0. The unauthorized receiver recorded 0 bytes in every run. [Technical report v5](https://doi.org/10.5281/zenodo.24709442)
- **Signed receipts (v6).** Three downloads used the same 58-byte document. The receiver's signatures confirmed two deliveries totaling 116 bytes. The third delivery's received byte count remained unknown after key rotation. Restarting the system and restoring a backup preserved those results. [Technical report v6](https://doi.org/10.5281/zenodo.24783441)
- **Follow-up test, 4 December 2026.** During recovery from an interrupted acknowledgement, a manual retry and an automatic retry overlapped. Both reported the same confirmed 58 bytes. The document was downloaded once, and the next visit triggered no further receipt submission. This follow-up was run after v6 was published.
