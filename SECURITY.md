# Deployment and reporting

This release is a single-host dispatch reference for controlled staging. Use a trusted host and keep network access limited to the workflow client. The administration CLI assumes operating-system access is already authorized. The MCP host holds one identity context per server. Read the [trust boundaries](docs/design.md) and [operating guide](docs/operations.md) before providing credentials or shipment data.

Use GitHub private vulnerability reporting when available. Otherwise open an issue requesting a private contact channel without disclosing sensitive details. Include version, platform, expected behavior and a minimal reproduction with fictitious data in the private report. Keep keys, signed requests, receipts, client data and traces out of public issues.

Only the latest tagged release is evaluated. No guaranteed response time, certification or managed service is offered. If authority state cannot be verified, stop writes and reconcile against a trusted effect ledger.
