# ADR 0004: Ollama bound to the cs-ai bridge address
Status: Accepted (2 Dec 2026)
Context: Containers cannot reach the host's 127.0.0.1, so OLLAMA_HOST=127.0.0.1 would cut off the AI Gateway container.
Decision: OLLAMA_HOST=172.31.40.1:11434 (gateway of the internal cs_ai Docker network). UFW allows 11434
only from the AI Gateway's fixed address 172.31.40.10.
