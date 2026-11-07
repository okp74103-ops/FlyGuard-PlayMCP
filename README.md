# FlyGuard PlayMCP

Invitation-only fictional security experience. Synthetic documents are read/exported through the unchanged FlyGuard Native guards and actual local HTTP receivers. This is separate from the private document workspace.

Build the root Dockerfile. Listen port8000. Set PUBLIC_HOST to the exact allocated HTTPS hostname (no scheme/path). BIND_HOST=0.0.0.0 and the JSON manifest path are set in the image. Only SHA256 invitation hashes are committed; the random private invitation keys are held outside this repository. Do not replace authentication with anonymous access.

Each process starts a new explicitly identified fictional run, with two separate invited experiences and two fixed Native sessions per experience. Earlier history/usage is not claimed restored across containers. Do not run multiple replicas against the same experience. Original1024B document/4096B actor limits, permissions, final guards, unknown transport outcomes, and no automatic learning are preserved.

Five tools: list_demo_documents, read_demo_document, send_demo_document, switch_demo_session, get_demo_evidence. Start with ledger read and approved send. Each result is real guard/receiver output, not a prerecorded verdict. The content is synthetic; no real customer documents are shipped. Read playmcp_demo/README.md for limits.
