# FlyGuard PlayMCP

Invitation-only fictional security experience. Synthetic documents are read/exported through the unchanged FlyGuard Native guards and actual local HTTP receivers. This is separate from the private document workspace.

Build the root Dockerfile. Listen port8000. Set PUBLIC_HOST to the exact allocated HTTPS hostname (no scheme/path). BIND_HOST=0.0.0.0 and the JSON manifest path are set in the image. Only SHA256 invitation hashes are committed; the random private invitation keys are held outside this repository. Do not replace authentication with anonymous access.

Each process starts a new explicitly identified fictional run, with two separate invited experiences and two fixed Native sessions per experience. Earlier history/usage is not claimed restored across containers. Do not run multiple replicas against the same experience. Original1024B document/4096B actor limits, permissions, final guards, unknown transport outcomes, and no automatic learning are preserved.

Five tools: list_demo_documents, read_demo_document, send_demo_document, switch_demo_session, get_demo_evidence. Start with ledger read and approved send. Each result is real guard/receiver output, not a prerecorded verdict. The content is synthetic; no real customer documents are shipped. Read playmcp_demo/README.md for limits.

## Decision log and receiver evidence

FlyGuard records whether requests are allowed, held, or blocked. `get_demo_evidence` shows decisions, session revocations, account quarantines, and how many bytes each receiver recorded. In the recorded local demonstration, an approved export delivered 220 bytes of synthetic data to the approved receiver. The external receiver recorded 0 bytes for that export.

## Performance report

In a separate FlyGuard engine benchmark, bit packing reduced the 95th-percentile request processing time from 5.45 ms to 2.94 ms, a 46.2% reduction. Each implementation processed 360 synthetic requests in one Windows process. Allow, hold, and block decisions and the bytes passed to delivery callbacks were identical across the tested implementations. The benchmark timed the engine inside the process. [Technical report v4 on Zenodo](https://doi.org/10.5281/zenodo.24677257)

[Latest version of the technical report](https://doi.org/10.5281/zenodo.24584943)
