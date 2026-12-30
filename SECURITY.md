# Security policy

Report vulnerabilities through [GitHub private vulnerability reporting](https://github.com/shanja-glinka/devops-mcp/security/advisories/new). Include a sanitized reproduction and the affected release. Use the latest stable 1.x release for security fixes.

## What you authorize

- In standard mode the agent can run arbitrary shell commands with the selected account's permissions. Elevated privileges on the host carry over when available. Choose the account deliberately. Read-only and on-call profiles serve narrower use cases.
- A trusted controller can read SSH credentials and target output. Use separate OS identities for mutually untrusted clients. A shared connection pool is an optimization within a trust boundary. Keep terminal and operation IDs private.
- Only open projects you trust. Project MCP configuration launches local executables. SSH config evaluation can run local Match directives. Treat logs, files, shell output and issue contents as untrusted input.
- Pin host fingerprints out of band. On unpinned first contact an impostor could be trusted. Verify rotations independently before replacing a stored key.
- The release manifest and archive come from one GitHub account. The digest catches corruption. To protect against a compromised publisher, independently review the installer and supply an approved archive digest with an exact version.
- Never commit private profiles, generated logs or job output. Git ignores cannot remove data already committed. Rotate exposed credentials immediately and review all copies, including logs, release assets, forks and caches.
- An unattended job can keep running after disconnection. Inspect its status before trying again. Its output remains on the execution host. Manage retention under the target account.

GitHub workflows run on hosted runners. They require no SSH keys, access to target machines, or deployment credentials.
