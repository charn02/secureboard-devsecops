# SecureBoard — Security-first Task Management

SecureBoard is a security-first task management workspace for teams that need secure authentication, controlled data access, and auditable work tracking. It implements practical controls that map to common web-application risks.

> This repository is a defensive security project. The ZAP workflow is manually triggered and must be used only against a SecureBoard environment you own or are explicitly authorized to test.

## Security controls demonstrated

| Control | Implementation |
| --- | --- |
| Password protection | `scrypt` password hashing with a random salt and constant-time verification |
| Session security | Cryptographically random, server-side session tokens in `HttpOnly`, `SameSite=Strict` cookies |
| CSRF defence | Per-session token required on every state-changing API request |
| Login-abuse protection | Per-IP, time-window rate limiting for authentication attempts |
| Input safety | Server-side allow-list validation and payload-size limits |
| Authorization | Every task query is scoped to the authenticated user ID |
| Browser defences | CSP, clickjacking protection, `nosniff`, strict referrer and permissions policies |
| Accountability | Audit records for registration, login, logout, task creation and task updates |
| Administration | Role-based admin console with workspace metrics, user directory and recent security activity |
| DevSecOps | Node tests, syntax checks, npm audit and an authorized ZAP baseline workflow |

## Stack

- Node.js 24 built-in HTTP server and `node:sqlite`
- SQLite with foreign-key enforcement
- Browser JavaScript and CSS (no third-party runtime dependencies)
- GitHub Actions security pipeline

## Run locally

```bash
git clone https://github.com/charn02/secureboard-devsecops.git
cd secureboard-devsecops
cp .env.example .env
npm test
npm start
```

Open `http://localhost:3000`, create an account, and create a few tasks. The SQLite database is created locally under `data/` and is intentionally ignored by Git.

The first account created in a new workspace becomes the administrator. Administrators can open the **Admin console** to view workspace metrics, user roles, and the recent audit trail. All other accounts remain members and are blocked at the API layer from accessing administrator data.

## Verify security behaviour

```bash
npm run check
npm test
```

The tests cover password verification, weak-registration rejection and task allow-list validation. The workflow also runs `npm audit` to keep the dependency surface visible.

## ZAP baseline scan

The `Authorized ZAP baseline scan` workflow requires a staging URL you own or have written permission to scan. It does not run automatically against arbitrary sites. OWASP ZAP supports baseline and automated security testing; see its [official documentation](https://www.zaproxy.org/docs/).

## Suggested screenshots for GitHub

1. SecureBoard task board after login
2. GitHub Actions security-checks run
3. Authorized ZAP baseline-scan report from your own staging deployment

## Responsible use

Use security tools only on systems you own or have explicit permission to test. This project is meant to demonstrate defensive engineering, not to target third-party systems.
