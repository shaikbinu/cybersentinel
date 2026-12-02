# ADR 0001: Valkey instead of Redis
Status: Accepted (2 Dec 2026)
Context: Redis 7.4+ is licensed RSALv2/SSPLv1 (AGPLv3 option from Redis 8), awkward for a commercial product.
Decision: Use Valkey (BSD-3-Clause), protocol compatible with Redis clients.
Consequences: Same client libraries; ACLs and TLS configured as for Redis.
