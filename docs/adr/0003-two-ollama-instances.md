# ADR 0003: Production Ollama without internet; staging instance for model downloads
Status: Accepted (2 Dec 2026)
Decision: Production Ollama is blocked from the internet (systemd IPAddressDeny + firewall). A separate
staging instance downloads, verifies and benchmarks models via the egress proxy; approved models are
promoted by digest. Implemented in phase 6a; phase 1 installs the production service only.
