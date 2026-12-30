---
title: Databases, cache, messaging and secrets for applications
description: Use the shared PostgreSQL, Redis and Kafka services from your application, get credentials from Vault, and know how application data is backed up.
order: 3
updated: 2026-12-26
---

Swirl Cloud runs shared data services so your applications do not have to run their own. This page explains what is available, how an application asks for it in its onboarding contract, where the credentials come from, which limits apply, and how application data is backed up. Read it before you connect an application to a database, a cache or a message broker.

## What is available

| Service | What you get | Isolation between applications and environments |
| --- | --- | --- |
| [PostgreSQL](https://www.postgresql.org/docs/) 18 | A database and a login per environment, created by your application | Separate databases and logins |
| [Redis](https://redis.io/docs/) 8 | A disposable cache | A user per environment, limited to keys starting with `<app>:<env>:` |
| [Kafka](https://kafka.apache.org/documentation/) (KRaft) | Topics and consumer groups | A SCRAM user per environment, limited to topics and groups starting with `<app>.<env>.` |
| Vault transit | Encryption of sensitive fields, with a key that never leaves Vault | A key per application and environment |
| ClamAV | Malware scanning of uploaded files | Reachable from every application environment (`int`, `uat`, `prod`) and from `corp` |

No data service runs inside an application environment: every environment uses the shared services, with its own credentials. The platform also runs MongoDB 9, but it is not part of the application contract and accepts connections only from inside the platform's own namespace.

## Ask for a data service

List the services in the `deployment` block of your [onboarding contract](deploy-an-application.md#the-onboarding-contract):

```json
"dataServices": ["postgres", "redis", "kafka"]
```

When an administrator onboards the repository, the platform creates separate credentials for every registered environment (`int`, `uat` and `prod`). Applications on a separate application cluster reach the same services through a protected gateway.

## Where credentials come from

Credentials live in [Vault](https://developer.hashicorp.com/vault/docs). Your application reads them with an ExternalSecret through its environment's secret store, and [External Secrets](https://external-secrets.io/) turns them into a Kubernetes Secret in your namespace. A store can only hand an application its own keys: another application's keys, platform keys and searches across the store are refused.

| Vault path | Fields | Used by |
| --- | --- | --- |
| `apps/<app>/<env>/database` | `username` (`<app>_<env>`), `database`, `password` | Your application's pods |
| `apps/<app>/<env>/postgres-admin` | `username`, `password` | Your database setup Job only |
| `apps/<app>/<env>/redis` | `username`, `password` | Your application's pods |
| `apps/<app>/<env>/kafka` | `username`, `password` | Your application's pods |

Service addresses are in the public environment inventory that onboarding commits to your repository (`infra/deployment-environments.json`): PostgreSQL on port 5432, Redis on 6379, and Kafka's SCRAM listener on 9094. Credentials never go in Git. Reruns of onboarding never rotate credentials that already exist.

## PostgreSQL

Your application owns its database. Its own setup Job, run as an Argo CD sync hook, creates the environment's database and role, so the application deploys the same way anywhere. On the shared server the Job signs in with a provisioning login (`<app>_<env>_provisioner`) instead of the platform administrator. That login can create databases and roles and manage only the ones it created: it cannot touch another application's or the platform's roles, create a superuser or grant itself a platform role. Give its Secret to the Job only; your pods need the role's credential, not the provisioning login.

Limits on the shared server:

- Each environment's role holds at most **30 connections**. Size connection pools within that, for example 10 per replica with up to three replicas. The whole server allows 100 connections (200 on the large sizing profile).
- A transaction left idle for 10 minutes is ended.
- An environment's `settings.json` may add `"databaseTimeouts": {"statementSeconds": 30, "lockSeconds": 5}` (up to 3600 and 600). Long migrations need a longer limit, or none, in that environment.
- In `ALTER ROLE`, leave out `NOSUPERUSER`, `NOREPLICATION` and `NOBYPASSRLS`; they are fine in `CREATE ROLE`.

The platform logs every sign-in and every schema and role change, kept for about a year for audits. Onboarding never drops, empties or re-owns an existing database. To keep one, an administrator moves its ownership to the environment's role, stores its credentials in Vault and sets `"databaseName"` in that environment's `settings.json`.

## Redis

Use Redis as a disposable cache, never for durable jobs: it is not backed up. Each environment's user may run only these commands, on keys under its own prefix:

- `GET`, `MGET`, `SET`, `DEL`, `UNLINK` and `EXISTS`;
- `EXPIRE`, `PEXPIRE`, `TTL` and `PTTL`;
- `KEYS` and `SCAN`;
- `PING`, `INFO`, `HELLO`, `SELECT`, `CLIENT SETINFO` and `CLIENT SETNAME`.

Counters and scripts (`INCR`, `EVAL` and the like), lists, hashes, sets and publish/subscribe are refused. The access list isolates values, not metadata: `KEYS` and `SCAN` still list other environments' key names, and `INFO` shows server statistics. Never put secrets or personal data in key names.

## Kafka

Applications connect to the SCRAM listener on port 9094 with their environment's user, and create and use topics and consumer groups under their own prefix. Kafka throttles each user per broker:

| Environment | Produce | Fetch | Topic and partition creation |
| --- | --- | --- | --- |
| `int`, `uat` | 4 MiB/s | 8 MiB/s | 5 partitions a second |
| `prod` | 16 MiB/s | 32 MiB/s | 10 partitions a second |

A throttled client slows down rather than fails; size bulk loads within these rates. Kafka topics are not backed up, so applications must tolerate rebuilding from their own state.

## Encrypt sensitive fields

For fields such as bank details or identity numbers, add `"fieldEncryption": {"serviceAccount": "shop-server"}` to `deployment`. Onboarding creates a Vault transit key per environment that cannot be exported or read, and a role that lets only that service account encrypt, decrypt and rewrap with it. Your application sends the value to Vault and stores the `vault:v1:...` ciphertext it gets back. After a key rotation, old ciphertexts still decrypt, and `rewrap` moves them to the newest version without exposing them.

## Scan uploaded files

ClamAV scans files your application receives. It is reachable from every application environment and from `corp`. Open TCP `clamav.<internal zone>:3310` and use clamd's `INSTREAM` protocol. Files up to 50 MB are accepted; Office macros, password-protected files and archives past the scan limits are refused as well as malware. Refuse a file on `FOUND`, and treat any other answer or a timeout as "cannot check now". ClamAV keeps no file, only each result, and a refused file raises the `MalwareDetected` alert.

## Backups of application data

| Data | Protection | Recovery point |
| --- | --- | --- |
| PostgreSQL databases | Full dump in the nightly archive, plus dumps every six hours | Up to 6 hours |
| SQLite databases and files on your own volumes | Nightly archive, when the Deployment declares them (below) | Up to 24 hours |
| Every Longhorn volume | Daily volume backup, when off-site backup storage is configured | Up to 24 hours, crash-consistent |
| Redis, Kafka topics | Not backed up | None |

There is no point-in-time recovery for PostgreSQL. To include data on your own volume, annotate the Deployment with absolute paths inside the main container:

```yaml
metadata:
  annotations:
    swirl-cloud.io/backup-sqlite: /data/app.sqlite
    swirl-cloud.io/backup-files: /data/uploads
```

The volume must be writable, because each SQLite database is copied next to itself first. A copy that fails fails the backup run, so you hear about it. Applications that hold personal data should request volumes with the `longhorn-encrypted` StorageClass.

`uat` or `int` can also receive a copy of the production database with personal data masked by SQL you keep in your repository (`"anonymize": "infra/anonymize.sql"`). An administrator runs the refresh; it rolls back entirely if the masking fails or real email addresses or phone numbers remain.

## High availability

By default each data service runs as a single instance. Administrators can turn on high availability profiles, each an explicit migration with downtime:

- **PostgreSQL:** a primary and two synchronous standbys on three servers. Acknowledged commits survive the loss of one server; clients must reconnect after a failover.
- **Kafka:** three controllers and three brokers, three replicas per topic and at least two in sync for a write. Producers must use `acks=all`.
- **Redis:** Sentinel-managed replicas behind a single address.

Replicas are not backups: keep off-site backups either way.

## Managed tenant DBaaS, vector search and S3 object storage

For projects that need dedicated, tenant-isolated datastores instead of the shared cluster instances above, the **Cloud Console** (`https://cloud.example.com/console/#resources`), `swirl` CLI, and OpenTofu provider (`swirl-cloud/swirlcloud`) provision per-project services inside isolated `tenant-<org>-<project>` namespaces (and the platform chart also provides matching opt-in `infra` Helm toggles):

| Engine | Role | Licence | Opt-in platform toggle |
| --- | --- | --- | --- |
| CloudNativePG PostgreSQL 18 | Dedicated relational clusters with read replicas, major upgrades, instant forks, and minute-level WAL PITR | PostgreSQL | `postgresHa.enabled` |
| Valkey | Dedicated Redis-compatible in-memory cache and broker | BSD-3-Clause | `valkey.enabled` |
| MariaDB 11.8 LTS | Dedicated MySQL-compatible relational database | GPL-2.0-only | `mariadb.enabled` |
| ClickHouse | Dedicated OLAP analytical database (Altinity Operator) | Apache-2.0 | `clickhouse.enabled` |
| Qdrant | Dedicated vector database for AI embeddings, semantic search, and RAG | Apache-2.0 | `qdrant.enabled` |
| FerretDB | MongoDB wire-compatible document database proxy backed by PostgreSQL (zero SSPL exposure) | Apache-2.0 | `ferretdb.enabled` |
| Apache Kafka KRaft | Dedicated event streaming cluster | Apache-2.0 | `kafkaHa.enabled` |
| RabbitMQ | Dedicated AMQP message broker | MPL-2.0 | `rabbitmq.enabled` |
| NATS JetStream | Lightweight high-throughput pub/sub and JetStream queue | Apache-2.0 | `nats.enabled` |
| OpenSearch | Dedicated full-text search and analytics engine | Apache-2.0 | `opensearch.enabled` |
| Garage S3 & SeaweedFS | S3-compatible object storage provisioned via Kubernetes COSI (`BucketClaim`) with Vault-stored keys | AGPL-3.0 / Apache-2.0 | `objectStorage.garage.enabled`, `objectStorage.seaweedfs.enabled` |

See [Console: FinOps, compliance, fleet and IaaS](console-finops-compliance-and-iaas.md) for provisioning workflows, sizing, and pricing.

## Learn more

- [Deploy an application](deploy-an-application.md)
- [Backups and restore](../operations/backups-and-restore.md)
- [High availability](../operations/high-availability.md)
- [PostgreSQL documentation](https://www.postgresql.org/docs/)
- [Kafka documentation](https://kafka.apache.org/documentation/)
- [Vault documentation](https://developer.hashicorp.com/vault/docs)
