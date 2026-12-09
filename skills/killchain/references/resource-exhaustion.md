# Resource Exhaustion and Availability

Applies to every language. A request, message or file that makes the service burn CPU, memory, disk, connections or worker slots is a vulnerability when one attacker can degrade the service for other users. Work that only slows the attacker's own process is not.

For each finding, name three things: the input, the unbounded cost it drives, and who else is hurt. Check upstream limits (reverse proxy, API gateway, WAF, container limits) before you call a path unbounded. If they live outside the repo, report `needs_validation`. Never stress a live or shared service to prove it.

Checkpoints: SA-GO-14..16, SA-NODE-16, SA-EXPRESS-07..08. Review prompt: SA-LLM-40. Protocol-level issues (smuggling, brokers, webhooks) are in `protocols-and-rpc.md`.

## 1. Missing server timeouts (slowloris)

A client that opens a connection and sends one byte a minute holds a worker for as long as the server allows. Enough of them and nobody else gets in.

```go
// VULNERABLE: no timeouts at all, and the package-level helper cannot set any (SA-GO-14)
log.Fatal(http.ListenAndServe(":8080", mux))

// VULNERABLE: a Server literal without ReadHeaderTimeout or ReadTimeout (SA-GO-15)
srv := &http.Server{Addr: ":8080", Handler: mux}

// SECURE
srv := &http.Server{
    Addr:              ":8080",
    Handler:           mux,
    ReadHeaderTimeout: 5 * time.Second,
    ReadTimeout:       15 * time.Second,
    WriteTimeout:      30 * time.Second,
    IdleTimeout:       60 * time.Second,
}
log.Fatal(srv.ListenAndServe())
```

Outbound calls need a deadline too, or a slow dependency pins every worker:

```python
# VULNERABLE: no timeout, waits forever
r = requests.get(url)
# SECURE: (connect, read)
r = requests.get(url, timeout=(3.05, 10))
```

| Stack | Where to look |
|-------|---------------|
| Go | `http.Server` fields, `http.Client{Timeout:}`, `context.WithTimeout` on DB and RPC calls |
| Node | `server.headersTimeout`, `requestTimeout`, `keepAliveTimeout` (defaults exist since Node 18; check they were not set to 0) |
| Java | Tomcat `connectionTimeout`, Jetty `idleTimeout`, `HttpClient.connectTimeout` and per-request `timeout` |
| Python | gunicorn `--timeout`, `requests`/`httpx` `timeout=`, uvicorn `--timeout-keep-alive` |
| nginx, Envoy | `client_header_timeout`, `client_body_timeout`, `request_timeout` |

## 2. Unbounded request bodies and reads

```go
// VULNERABLE: reads the whole body into memory (SA-GO-16)
data, _ := io.ReadAll(r.Body)

// SECURE: cap it first
r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
data, err := io.ReadAll(r.Body)
```

```js
// VULNERABLE: 1 GB of JSON parsed in memory (SA-EXPRESS-07)
app.use(express.json({ limit: '1gb' }));
// SECURE: keep the 100kb default, raise it only on the one route that needs it
app.use(express.json({ limit: '100kb' }));
```

```js
// VULNERABLE: no size or count limit on uploads (SA-EXPRESS-08)
const upload = multer({ dest: '/tmp/uploads' });
// SECURE
const upload = multer({ dest: '/tmp/uploads', limits: { fileSize: 5 * 1024 * 1024, files: 1 } });
```

Also check: Python `await request.body()` and `request.stream()` with no cap, Java `request.getInputStream().readAllBytes()`, Spring `spring.servlet.multipart.max-file-size`, `Content-Length` trusted for allocation, temp files never deleted on abort.

## 3. ReDoS

A regex with nested or overlapping quantifiers backtracks exponentially on a crafted string. Node, Python, Java, Ruby and PCRE are all affected. Go's `regexp`, Rust's `regex` and RE2 are linear and are not.

```js
// VULNERABLE: user input becomes the pattern (SA-NODE-16)
const re = new RegExp(req.query.q);
// SECURE: escape it so it is a literal, and cap the length
const re = new RegExp(escapeRegExp(String(req.query.q).slice(0, 100)));
```

```python
# VULNERABLE: (a+)+ style, input is unbounded
EMAIL = re.compile(r"^([a-zA-Z0-9]+)+@example\.com$")
# SECURE: no nesting, and check length first
EMAIL = re.compile(r"^[a-zA-Z0-9]+@example\.com$")
```

Red flags in a pattern: `(a+)+`, `(a*)*`, `(a|a)+`, `(.*)*`, `(\w+\s?)+$`. Fix by removing the nesting, using atomic groups or possessive quantifiers where the engine has them, switching to a linear engine, or capping input length before matching.

## 4. Decompression and archive bombs

A 40 KB zip can inflate to gigabytes, and nested archives multiply that. The size check must run on the expanded bytes, not the upload.

```python
# VULNERABLE: trusts the archive
with zipfile.ZipFile(path) as z:
    z.extractall(dest)

# SECURE: cap total size, member count and ratio while reading
MAX_TOTAL, MAX_FILES = 100 * 1024 * 1024, 1000
with zipfile.ZipFile(path) as z:
    infos = z.infolist()
    if len(infos) > MAX_FILES or sum(i.file_size for i in infos) > MAX_TOTAL:
        raise ValueError("archive too large")
    z.extractall(dest)  # file_size is attacker-declared: also stream-count bytes on write
```

`file_size` in the header is declared by the attacker. Count bytes as you write. The same applies to gzip request bodies (`Content-Encoding`), PNG/image dimensions, PDF and Office files (zip inside), and tar members. Path traversal in archive names is a separate bug (see the file upload references).

## 5. Unbounded loops, allocations and pagination

```js
// VULNERABLE: client chooses the page size
const rows = await db.find().limit(Number(req.query.limit));
// SECURE: clamp it
const limit = Math.min(Math.max(Number(req.query.limit) || 20, 1), 100);
```

Check: `make([]T, n)` or `new byte[n]` where `n` comes from input, `for i in range(user_count)`, recursion on user-shaped data, `?expand=` and `?include=` that fan out, `export all` endpoints, sorts and aggregates over unindexed columns, GraphQL aliases and batching (see the GraphQL reference).

## 6. Depth limits for XML and JSON

Deeply nested input overflows the stack or blows up memory. Billion laughs is covered in `xxe-prevention.md`. For JSON and YAML, set a max depth and a max size before parsing. Python `json` raises `RecursionError` at about 1000 levels, so catch it. YAML anchors and aliases expand like entities: use `safe_load` and cap the input size.

## 7. Missing rate limits on expensive endpoints

Rate limits matter most where one request costs real work: login (password hashing), password reset and OTP (email or SMS cost), search, export, report generation, file conversion, LLM calls. A missing limit alone is not a finding when a body cap, a queue and per-tenant quotas already bound the work. Check the key too: a limit keyed on a client-set header or on the IP behind a shared proxy can be bypassed or can lock out everyone.

## 8. Unbounded goroutines, threads and queues

```go
// VULNERABLE: one goroutine per request item, no limit
for _, item := range items {
    go process(item)
}
// SECURE: bounded workers
sem := make(chan struct{}, 16)
for _, item := range items {
    sem <- struct{}{}
    go func() { defer func() { <-sem }(); process(item) }()
}
```

Also: Java `Executors.newCachedThreadPool()` fed by requests, `new LinkedBlockingQueue<>()` with no capacity, Node `Promise.all` over a user-sized array, Python `asyncio.gather` over unbounded input, in-memory job queues with no max length, per-user maps and caches with no eviction, and background work that keeps running after the client disconnects (pass the request context through).

## Audit checklist

1. Every HTTP server has header, read, write and idle timeouts. Every outbound client has a connect and a total timeout.
2. Every body, upload and stream read has a size cap before it is buffered. Proxy limits are noted.
3. Regexes with nested quantifiers never see unbounded or untrusted input. User input is never compiled as a pattern unescaped.
4. Archives and compressed bodies are capped on expanded size, member count and nesting depth.
5. Page size, `limit`, `depth`, `expand` and batch size are clamped server-side.
6. Parsers for XML, JSON and YAML have depth and size limits.
7. Expensive endpoints have a rate limit keyed on the authenticated principal.
8. Concurrency, queue length and cache size are bounded. Work is cancelled when the client goes.

## Severity

| Severity | Condition |
|----------|-----------|
| High | Unauthenticated, one small request (or one connection) exhausts memory or crashes the process; or a bomb or ReDoS input a few KB in size stalls a shared worker |
| Medium | Needs authentication, or needs sustained volume, or the bound exists but is very high (1 GB body cap) |
| Low | Hardening: timeouts and caps missing where upstream limits probably exist; self-limiting work |

Report as `needs_validation` when the cap may live in a proxy or gateway outside the repo.

Partly based on cloudflare/security-audit-skill (MIT), skills/security-audit/RESOURCE-EXHAUSTION-AND-AVAILABILITY.md
