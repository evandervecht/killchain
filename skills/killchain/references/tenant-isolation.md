# Tenant Isolation and Data Lifecycle

This guide applies to every language. It covers multi-tenant systems: one deployment, many customers
(tenants, orgs, workspaces, accounts). A tenant bug is rarely a single bad line. It is a missing line
in one of many code paths. The audit is a hunt for the path that forgot the tenant.

Related: `api-security.md` (object-level authorization), `authentication-patterns.md` (sessions),
`compliance-gdpr.md` (erasure), `llm-security.md` (RAG and vector store isolation, SA-AI-LLM-*).
For an LLM review of this topic, see SA-LLM-42 in `checkpoints.yaml`.

## The Core Rule

The tenant id comes from the authenticated session or token. Never from the request body, query
string, header, or URL the client controls. Every read and every write carries that id, in every
layer: database, cache, search, object storage, queue, log, export.

Ask one question for each data store the app touches: "If tenant A sends tenant B's id, what stops it?"

## 1. Queries Missing the Tenant Filter

### ORM

```python
# VULNERABLE: any logged-in user can fetch any tenant's invoice by id
invoice = Invoice.objects.get(pk=invoice_id)

# SECURE: scope every query through the session tenant
invoice = Invoice.objects.get(pk=invoice_id, tenant_id=request.user.tenant_id)
```

```javascript
// VULNERABLE
const doc = await Document.findByPk(req.params.id);

// SECURE
const doc = await Document.findOne({ where: { id: req.params.id, tenantId: req.session.tenantId } });
```

A default scope or a base repository that injects the tenant is better than a filter at each call
site. Then audit the escapes: `unscoped()`, `.objects.all_tenants`, `withoutGlobalScopes()`,
`IgnoreQueryFilters()`, `Model.unscoped`, raw queries, and admin helpers.

### Raw SQL

```go
// VULNERABLE: no tenant predicate
row := db.QueryRow("SELECT * FROM invoices WHERE id = $1", id)

// SECURE
row := db.QueryRow("SELECT * FROM invoices WHERE id = $1 AND tenant_id = $2", id, tenantID)
```

Check joins too. `JOIN users u ON u.id = i.user_id` with the filter only on `invoices` can still pull
another tenant's `users` row. `UPDATE` and `DELETE` need the filter as much as `SELECT`.
A `GROUP BY` report or a `COUNT` without the filter leaks totals.

## 2. Tenant Id Taken From the Request

```javascript
// VULNERABLE: the client picks the tenant
const tenantId = req.body.tenantId;
const rows = await db.query('SELECT * FROM projects WHERE tenant_id = $1', [tenantId]);

// SECURE: the session decides
const tenantId = req.session.tenantId;
```

```python
# VULNERABLE
org_id = request.args.get("org_id")
projects = Project.query.filter_by(org_id=org_id).all()

# SECURE
projects = Project.query.filter_by(org_id=current_user.org_id).all()
```

A tenant id in the URL (`/orgs/:orgId/projects`) is fine only if middleware checks that the session
user is a member of that org before the handler runs. Check that the middleware runs on every route
of the group. The same applies to a `X-Tenant-Id` header and to a tenant claim in an unsigned token.
Mass assignment is the write-side form: `Model.create(req.body)` lets the client set `tenant_id`.

Regex checkpoints: SA-NODE-21, SA-PY-26.

## 3. Cross-Tenant Cache Keys

```python
# VULNERABLE: key has no tenant, first tenant to ask fills it for all
cache.set(f"dashboard:{user_role}", data)

# SECURE
cache.set(f"t:{tenant_id}:dashboard:{user_role}", data)
```

Look for: Redis, Memcached, in-process memoization (`lru_cache`, `@Cacheable`), CDN or HTTP cache
(`Cache-Control: public` on a tenant response, missing `Vary`), and per-host cache of a signed URL.
Also check cache invalidation: a key built with the tenant on write but without it on delete leaves
stale data.

## 4. Shared Object Storage

```javascript
// VULNERABLE: client chooses the key, any tenant's file is reachable
const key = `uploads/${req.query.path}`;

// SECURE: tenant prefix is built server side, the client part is validated
const key = `tenants/${req.session.tenantId}/${path.basename(req.query.name)}`;
```

Check: one bucket for all tenants with no prefix check, presigned URLs created for a key the client
named, listing without a prefix, public-read ACLs, and predictable object names. Sequential ids
are guessable; random ids are not authorization. See `path-traversal-prevention.md` for `../`.

## 5. Background Jobs, Exports and Webhooks

Jobs run outside the request, so the session is gone. If the job payload has only a record id,
the worker may load it with no tenant check or run under a service account that sees every tenant.

```python
# VULNERABLE: worker fetches by id with a global connection
@task
def export_report(report_id):
    report = Report.objects.get(pk=report_id)

# SECURE: tenant is part of the payload and enforced when loading
@task
def export_report(tenant_id, report_id):
    report = Report.objects.get(pk=report_id, tenant_id=tenant_id)
```

Also check: a thread-local or context-var tenant that leaks between jobs on a reused worker (never
cleared), CSV or PDF exports that run an unscoped query, scheduled reports mailed to a stored address
without re-checking membership, and webhook deliveries that fan out to the wrong tenant's endpoint.

## 6. Search Indexes and Derived Data

One shared index must filter by tenant on every query, as a mandatory filter built server side, not
a user-supplied one. Check Elasticsearch, OpenSearch, Algolia, Meilisearch, Postgres full text,
vector stores, autocomplete and "related items" features. Aggregations, facets, suggest, and
`more_like_this` often skip the filter. Analytics tables, ML features, and materialized views copy
data out of the scoped store and must carry the tenant id too.

## 7. Row-Level Security

Postgres RLS is a good second layer. It fails silently when misconfigured.

```sql
-- VULNERABLE: table has policies but RLS is not enabled, so they do nothing
CREATE POLICY tenant_iso ON invoices USING (tenant_id = current_setting('app.tenant')::uuid);

-- SECURE
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_iso ON invoices USING (tenant_id = current_setting('app.tenant')::uuid);
```

Check: the app connects as the table owner or a superuser (bypasses RLS unless `FORCE`), the
`app.tenant` setting is set with `SET` instead of `SET LOCAL` and leaks across pooled connections,
`SECURITY DEFINER` functions, views (they run as the view owner), and tables added later without
RLS. A missing `WITH CHECK` lets a tenant insert rows for another tenant.

## 8. Soft Delete That Leaks

```python
# VULNERABLE: "deleted" rows still returned by a code path that forgot the flag
Invoice.objects.filter(tenant_id=tid, number=num)

# SECURE: default manager hides deleted rows; undelete is an explicit, authorized call
Invoice.active.filter(tenant_id=tid, number=num)
```

Check: unique constraints that block or reveal a deleted row, joins that skip the `deleted_at IS NULL`
predicate, search and export that include flagged rows, and restore endpoints without ownership checks.

## 9. Deletion and Retention

A delete request or a retention timer must reach every copy. Build the list, then check each one.

| Copy | Question |
|------|----------|
| Primary database | Hard delete or only a flag? Foreign-key children? |
| Replicas, backups, snapshots | Retention window documented, expiry enforced, restores re-apply deletions? |
| Caches and CDN | Purged on delete, TTL short enough? |
| Search index, vector store | Document removed, not just hidden? |
| Object storage | Objects and all versions removed? |
| Logs, traces, error reports | PII scrubbed or retention bounded? |
| Analytics, data warehouse, ML datasets | Derived and aggregated copies handled? |
| Third parties (email, CRM, payments) | Deletion propagated? |

Tenant offboarding is the largest delete: check that a closed tenant's users, tokens, API keys,
webhooks, and storage are revoked, not just the tenant row. Also check that a reused tenant slug or
subdomain cannot inherit the old tenant's data or DNS (subdomain takeover).

## Audit Checklist

- [ ] Tenant id is derived from the session or token only
- [ ] Every query, including UPDATE, DELETE, joins and aggregates, has the tenant predicate or a default scope
- [ ] Scope escapes (`unscoped`, `IgnoreQueryFilters`, raw SQL) are reviewed one by one
- [ ] No mass assignment of `tenant_id` or `org_id`
- [ ] Cache, session, and rate-limit keys include the tenant
- [ ] Object keys and presigned URLs are built server side under a tenant prefix
- [ ] Job payloads carry the tenant and the worker enforces it; context is cleared between jobs
- [ ] Search, vector, and analytics stores filter by tenant on every query path
- [ ] RLS is enabled and forced, the app role is not the owner, `SET LOCAL` is used
- [ ] Soft-deleted rows are excluded by default
- [ ] Delete and retention reach backups, caches, search, logs, and derived data

## Severity Guidance

| Finding | Severity |
|---------|----------|
| Read or write of another tenant's data by changing an id or tenant parameter | Critical to High |
| Cross-tenant data in a shared cache, index, or storage path | High |
| Tenant id accepted from the request but a membership check still exists | Medium |
| Job or export runs unscoped but input is trusted | Medium |
| RLS present but not forced, or app role bypasses it, with an app-layer filter still in place | Medium |
| Deleted data survives in a derived store or backup past the stated retention | Medium (High under GDPR/HIPAA scope) |
| Soft-deleted row visible only to the same tenant | Low |

Before reporting, show the request that crosses the boundary: tenant A's session, tenant B's id, the
data that comes back. If you cannot build it, report it as a hardening gap.

Partly based on cloudflare/security-audit-skill (MIT), DATA-ISOLATION-AND-LIFECYCLE.md
