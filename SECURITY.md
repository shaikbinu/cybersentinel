# Security

## Reporting

Report suspected vulnerabilities privately to the project owner. Do not open public issues for
security problems.

## Secret handling

- Never commit passwords, API keys, tokens, private keys, certificates or customer data.
- Generated service credentials live on VM2 under `/srv/cybersentinel/secrets` (root, 0600) and are
  moved into OpenBao once it is initialised.
- OpenBao unseal key shares are never written to disk on VM2 or stored in this repository.
- The TLS certificate and key for the console are copied to VM2 by the customer
  (`/etc/cybersentinel/tls/`), never sent through chat, email or git.
