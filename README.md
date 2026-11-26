# AEGIS — Identity & Access Management

A dependency-free Go REST API demonstrating password authentication, opaque bearer sessions and role-based access control (RBAC).

## Run

Requires Go 1.23+. Run `go run .` and visit `http://localhost:8080/health`. For Docker: `docker build -t aegis .` then `docker run --rm -p 127.0.0.1:8080:8080 aegis`.

## API

| Method | Path | Access |
|---|---|---|
| GET | /health | Public |
| POST | /register | Public |
| POST | /login | Public |
| GET | /me | Authenticated |
| GET | /admin | Admin |
| POST | /logout | Authenticated |

Registration and login accept JSON with `email` and `password` (12–128 bytes). Login returns an opaque token; send it as `Authorization: Bearer TOKEN`. Registration always assigns the member role. To enable an admin, supply `AEGIS_ADMIN_EMAIL` and `AEGIS_ADMIN_PASSWORD` through your local environment before starting. Never commit real credentials.

## Design

Passwords use unique random salts and PBKDF2-HMAC-SHA256 (600,000 iterations). Sessions use 256-bit random tokens, store only SHA-256 token digests, expire after one hour, and can be revoked. A mutex protects the in-memory store. The authorization middleware checks the current role on each request.

## Tests

Run `go test -race ./...` and `go vet ./...`. Tests cover a PBKDF2 reference vector, registration, duplicate accounts, role injection, invalid credentials, authorization, expiration and logout.

## Scope and limitations

Educational MVP, not production-ready. Accounts and sessions are lost on restart. No TLS termination, rate limiting, email verification, MFA, password recovery, audit log or persistent database. Deploy only locally for demonstration; production requires these controls, resource limits, and security review. Prefer a maintained password-hashing library in production. Email validation is intentionally minimal.

MIT license.
