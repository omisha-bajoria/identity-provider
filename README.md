# Distributed Identity Provider

Zero-trust, post-quantum-ready identity system in Java 21.

## Prerequisites

| Tool | Version | Install |
|------|---------|---------|
| JDK  | 21+     | https://adoptium.net or `brew install temurin` |
| Maven | 3.9+  | `brew install maven` or https://maven.apache.org |
| Docker | any  | https://docs.docker.com/get-docker/ |

## Quick start

```bash
# 1. Start Postgres + Redis
docker compose up -d

# 2. Generate a local encryption key (one-time setup)
export ENCRYPTION_DEK=$(openssl rand -base64 32)

# 3. Generate RSA keys for JWT signing (Phase 1)
openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -pubout -out public.pem
export JWT_PRIVATE_KEY=$(base64 -i private.pem)
export JWT_PUBLIC_KEY=$(base64 -i public.pem)

# 4. Build the project
mvn clean install -DskipTests

# 5. Run the API
mvn -pl api spring-boot:run

# 6. Test it
curl -X POST http://localhost:8080/auth/register \
     -H "Content-Type: application/json" \
     -d '{"username":"alice","email":"alice@example.com","password":"s3cur3passw0rd!"}'
```

## Run the PQC crypto tests (no server needed)

```bash
mvn -pl crypto test
```

## Module layout

```
identity-provider/
├── core/        Domain models + CryptoProvider interface (no frameworks)
├── crypto/      Bouncy Castle PQC, FFM stub, Hybrid provider
├── auth/        Spring Boot auth endpoints + AuthService
├── permissions/ PolicyEngine interface + cloud adapters (Phase 4)
├── persistence/ Encrypted repositories, Flyway migrations
└── api/         Spring Boot entry point, application.properties
```

## Phase checklist

- [ ] Phase 1a — UserRepository + BCrypt registration
- [ ] Phase 1b — RSA JWT login + Redis session
- [ ] Phase 1c — Validate + logout
- [ ] Phase 2  — MFA (TOTP)
- [ ] Phase 3a — Bouncy Castle ML-DSA JWT signing
- [ ] Phase 3b — liboqs native bridge via FFM API
- [ ] Phase 4  — Multi-cloud permission sync (AWS + Azure + GCP)
