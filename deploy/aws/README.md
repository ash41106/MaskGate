# Deploying MaskGate on AWS (design only)

**Status: not deployed, not tested on AWS.** The prototype runs entirely on a laptop. Every AWS-dependent part sits
behind a small Python interface with a local default, so moving to AWS means writing one adapter per interface and
changing configuration. No masking, tagging, guard or audit-chain logic changes. This page lists those adapters and
the AWS settings they need. There is deliberately no Terraform/CDK here: we could not test it, so we did not ship it.

## What changes, interface by interface

| Concern | Interface in the code | Local default (tested) | AWS replacement (to build) |
|---|---|---|---|
| HMAC key | `KeyProvider.hmac_key() -> bytes` in `maskgate/config.py` | `EnvKeyProvider` reads `MASKGATE_HMAC_KEY` | `KmsKeyProvider`: a KMS-encrypted data key, decrypted once at start-up and held only in memory |
| Audit trail | `AuditSink.append() / entries()` in `maskgate/audit.py` | `FileAuditSink`: hash-chained JSONL plus a lock file | `S3ObjectLockSink`: same chain, one object per entry (or per batch) in a bucket with Object Lock in compliance mode |
| Who is calling | `AuthProvider.authenticate(headers) -> Principal` in `maskgate/auth.py` | `DemoHeaderAuth` trusts `X-User` / `X-Role` | `CognitoJwtAuth`: verifies the Cognito JWT (JWKS, `iss`, `aud`, `exp`) and maps a `cognito:groups` claim to a role |
| Database credentials | `MASKGATE_<BACKEND>_URL` env vars | `.env` | Secrets Manager secret injected into the task as an env var by ECS |
| Databases | SQLAlchemy URL | Docker Compose PostgreSQL 16 / MySQL 8.4 | Amazon RDS for PostgreSQL / MySQL (or Aurora) |
| Runtime | `uvicorn maskgate.api:app` | laptop | ECS Fargate service behind an internal ALB |

## Architecture

```mermaid
flowchart LR
  U[Analyst / support app] -->|JWT| ALB[Internal ALB]
  ALB --> ECS[ECS Fargate: MaskGate API]
  ECS -->|verify JWT| COG[Cognito user pool]
  ECS -->|decrypt data key once| KMS[KMS]
  ECS -->|read-only DB user| RDS[(RDS PostgreSQL / MySQL)]
  ECS -->|hash-chained entries| S3[(S3, Object Lock compliance mode)]
  SM[Secrets Manager] -.->|DB URL at task start| ECS
```

## The pieces

### 1. Key: KMS

- Create a symmetric KMS key. Generate a 32-byte data key once (`GenerateDataKey`) and store only the **encrypted**
  blob, e.g. in SSM Parameter Store.
- `KmsKeyProvider.hmac_key()` calls `kms:Decrypt` on that blob at start-up and caches the plaintext in memory.
  The key is never written to disk or logs, the same as today: SQL and the audit log only ever show `:mg_ipad` /
  `:mg_opad`, and the pads go to the driver as bound parameters.
- Rotation changes every HMAC token, which breaks joins on tokens across the rotation. Keep a `key_id` in each
  audit entry and rotate on a schedule the analysts know about.
- Task role permission: `kms:Decrypt` on that one key only.

### 2. Audit: S3 Object Lock

- Bucket with versioning plus Object Lock in **compliance** mode, and a retention period that matches the bank's
  record-keeping rules. Not even the root account can delete or overwrite an entry before retention expires.
- `S3ObjectLockSink.append()` keeps the chain exactly as today: `entry_hash = SHA-256(prev_hash + canonical JSON)`.
  It writes `audit/<yyyy>/<mm>/<dd>/<seq:012d>-<entry_hash>.json` with `PutObject` (`x-amz-object-lock-mode`,
  `retain-until-date`).
- Serialising appends: today a file lock does this. With several ECS tasks use either one chain per task
  (`audit/<task-id>/...`, each verified on its own) or a DynamoDB conditional write on the head hash. The first is
  simpler and is what we would build first.
- `verify()` is unchanged: list the objects in order and recompute the chain. Object Lock stops deletion, and the
  chain catches any reordering or a forged entry written with a different key prefix.
- Task role permissions: `s3:PutObject`, `s3:PutObjectRetention` and `s3:GetObject`/`ListBucket` on the prefix.
  **No** `s3:DeleteObject`, and no `s3:BypassGovernanceRetention`.

### 3. Who is calling: Cognito

- One user pool. One group per role: `maskgate-support`, `maskgate-analyst`, `maskgate-auditor`, `maskgate-dba`.
- `CognitoJwtAuth.authenticate()` verifies the bearer token against the pool's JWKS (signature, `iss`, `aud`/
  `client_id`, `exp`, `token_use`), then takes the role from `cognito:groups`. A user in several groups gets the
  **least** privileged role unless they pick one with a header that must also be in their groups. The audit `user`
  becomes the JWT `sub`.
- The demo `X-Role` header must be turned off in this mode; it exists only for the local demo.

### 4. Database: RDS + Secrets Manager

- MaskGate connects as a **read-only database user** (`SELECT` on the bank schema only). That is defence in depth
  on top of the read-only session MaskGate already sets (`default_transaction_read_only` / `SESSION TRANSACTION READ
  ONLY`) and the guard's refusal of every non-`SELECT` statement.
- No other application role should have direct `SELECT` on the PII tables. Otherwise people can simply go around
  the gateway. This is an organisational control, not something MaskGate can enforce.
- The connection URL is a Secrets Manager secret, injected into the ECS task definition with `secrets:` so it shows
  up as `MASKGATE_POSTGRES_URL` / `MASKGATE_MYSQL_URL`. No code change is needed.
- TLS to RDS: add `sslmode=verify-full` (psycopg) or `ssl_ca` (pymysql) to the URL.

### 5. Runtime: ECS Fargate

- Image: `python:3.11-slim` + `pip install .`; command `uvicorn maskgate.api:app --host 0.0.0.0 --port 8000`.
- Private subnets only, behind an **internal** ALB; the security group allows 8000 from the ALB only; RDS allows
  the database port from the task security group only.
- `policy.yaml` and `tags.json` are baked into the image (versioned with the code) or read from S3 at start-up.
  Tagging (`maskgate tag`) runs as a one-off ECS task against a read replica and writes `tags.json` for review
  before it is promoted.
- Logs: CloudWatch Logs. Logs carry SQL fingerprints and refusals, never result rows or key material, as today.

## What is not covered yet

- None of the four adapters above has been written or tested.
- Throughput with several tasks, connection pooling against RDS Proxy, and the S3 latency per audit append (with
  an fsync'd local file the measured p50 was 9-22 ms per append on a Windows laptop; see `results/report.md` section 4) have not been measured.
  Batching audit entries per request is the obvious step if S3 `PutObject` latency matters.
- Key rotation and re-tagging workflows are described above but not implemented.
