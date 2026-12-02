# ADR 0005: Phase 1 delivered as step scripts plus runbook, not Ansible
Status: Accepted (2 Dec 2026)
Context: One customer and one VM; the operator wants to run and understand every step.
Decision: Phase 1 is a set of small, idempotent bash step scripts (deploy/steps) driven by a written
runbook, each with a check. Ansible can wrap the same steps later if more deployments appear.
Consequences: Steps are readable and re-runnable; base OS steps 1-9 were done by hand and are verified by step 12.
