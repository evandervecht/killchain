# Protocols and RPC

Applies to every language. This file covers what happens between services and on long-lived connections: HTTP framing, gRPC, message brokers, webhooks, WebSockets and event streams. The common mistake is to treat "internal" as "trusted". A network position is not an identity, and a message that decodes is not a message that is authorized.

For each finding, name the peer identity at that hop, and show how it becomes the principal used for authorization. Use `needs_validation` when the control (broker ACL, service mesh mTLS, proxy config) lives outside the repo.

Checkpoints: SA-GO-17, SA-PY-21..22, SA-NODE-17, SA-JAVA-14. Review prompt: SA-LLM-41. Resource limits are in `resource-exhaustion.md`; GraphQL is in the GraphQL reference.

## 1. HTTP request smuggling

A front end (proxy, CDN, load balancer) and a back end disagree on where one request ends. The attacker hides a second request in the body of the first and it is read as another user's request.

- CL.TE: front end uses `Content-Length`, back end uses `Transfer-Encoding: chunked`.
- TE.CL: the reverse.
- TE.TE: both support chunked, but one is fooled by an obfuscated header (`Transfer-Encoding: xchunked`, a tab before the value).
- HTTP/2 downgrade: a request with a body is rewritten to HTTP/1.1 with attacker-set length headers, or header values contain `\r\n`.

```
POST / HTTP/1.1
Host: example.com
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```

```nginx
# VULNERABLE pattern: old proxy and a back end that accepts both headers
# SECURE: a current proxy, HTTP/2 or HTTP/1.1 end to end, and a back end that rejects
# requests with both Content-Length and Transfer-Encoding or with malformed chunking
```

What to check in a repo: proxy and CDN versions and config, the back-end server and its version, any hand-written HTTP parser or `net.Conn` reader, code that forwards `Transfer-Encoding` or `Content-Length` headers from the client to an upstream, and reuse of upstream connections between users. Do not send smuggling payloads at a shared system.

## 2. gRPC

```go
// VULNERABLE: no transport security (SA-GO-17)
conn, _ := grpc.Dial(addr, grpc.WithInsecure())
conn, _ := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))

// SECURE: TLS, or mTLS for service-to-service
creds := credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})
conn, _ := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
```

```python
# VULNERABLE (SA-PY-21)
channel = grpc.insecure_channel(target)
server.add_insecure_port("[::]:50051")
# SECURE
channel = grpc.secure_channel(target, grpc.ssl_channel_credentials())
server.add_secure_port("[::]:50051", grpc.ssl_server_credentials([(key, cert)]))
```

```java
// VULNERABLE (SA-JAVA-14)
ManagedChannel ch = ManagedChannelBuilder.forTarget(target).usePlaintext().build();
// SECURE
ManagedChannel ch = Grpc.newChannelBuilder(target, TlsChannelCredentials.create()).build();
```

Plaintext to `localhost` or a sidecar that terminates mTLS is fine. Flag it when the target is another host.

Also check:
- Auth interceptors cover unary and streaming methods, and the health and reflection services. An interceptor on unary calls only leaves streams open.
- Reflection (`reflection.Register`, `enable_server_reflection`, `ProtoReflectionService`) is off in production. It hands out the full API surface.
- The caller identity comes from the verified TLS peer or token, never from a field in the message (a `user_id` in the request body).
- Streams re-check authorization when the resource changes, and stop when the token expires.
- Message size limits are set (`MaxRecvMsgSize`, `max_receive_message_length`), and deadlines are propagated.

## 3. Message brokers (AMQP, Kafka, NATS, Redis)

```yaml
# VULNERABLE: broker open to the network with no auth and no TLS
rabbitmq: amqp://guest:guest@broker:5672/
kafka:    PLAINTEXT://broker:9092
nats:     nats://broker:4222
redis:    redis://broker:6379
# SECURE: authenticated and encrypted, least-privilege per service
rabbitmq: amqps://svc-orders:${PASSWORD}@broker:5671/orders
kafka:    SASL_SSL://broker:9093   # with ACLs: this service may only read topic "orders"
nats:     tls://broker:4222         # with an account and subject permissions
redis:    rediss://:${PASSWORD}@broker:6380  # and a Redis 6+ ACL user
```

Check: default `guest` credentials, a broker port reachable from the internet, no ACL per topic, queue or subject, one shared credential for all services, and tenant isolation built only from a name in the message body.

Trusting message content is the bigger bug. Schema validation proves shape, not who sent it.

```python
# VULNERABLE: the body says it is an admin event, so it is handled as one
def handle(msg):
    event = json.loads(msg.body)
    if event["type"] == "grant_role":
        grant(event["user"], event["role"])

# SECURE: authenticate the producer (signed message or broker ACL on the topic),
# and take the tenant from the authenticated channel, not from the body
```

Also check for deserializing bodies with `pickle`, Java serialization or YAML, dead-letter queues that expose secrets, redelivery that repeats a side effect (use an idempotency key), acknowledging before the work is committed, and stale messages overwriting newer state.

## 4. Webhook signatures

A webhook endpoint is public. Without a signature check, anyone can post a fake "payment succeeded".

```python
# VULNERABLE: no check, and a timing-leaking compare (SA-PY-22)
if hmac.new(secret, request.body, hashlib.sha256).hexdigest() == request.headers["X-Signature"]:
    handle(request)

# SECURE: raw bytes, constant-time compare, timestamp window
payload = ts.encode() + b"." + request.body
expected = hmac.new(secret, payload, hashlib.sha256).hexdigest()
if not hmac.compare_digest(expected, sig):
    abort(401)
if abs(time.time() - int(ts)) > 300:
    abort(401)   # replay window
```

```js
// VULNERABLE (SA-NODE-17)
const ok = crypto.createHmac('sha256', secret).update(raw).digest('hex') === sig;
// SECURE
const a = Buffer.from(expected, 'hex'), b = Buffer.from(sig, 'hex');
const ok = a.length === b.length && crypto.timingSafeEqual(a, b);
```

Check:
1. The signature is verified over the raw received bytes. A parsed and re-serialized body (`JSON.stringify(req.body)`) can differ, so body-parsing middleware must keep the raw body for this route.
2. Compare in constant time (`hmac.compare_digest`, `timingSafeEqual`, `MessageDigest.isEqual`, `subtle.ConstantTimeCompare`).
3. The signed data includes a timestamp, the server rejects old ones (about 5 minutes), and the event ID is stored so a replay is refused.
4. The secret is per endpoint or per account, and not in the repo.
5. The check runs before parsing and before any side effect, and a failure returns 401 without detail.

## 5. WebSocket

Browsers send cookies on a WebSocket handshake to any site. Without an Origin check, a malicious page can open an authenticated socket as the victim (cross-site WebSocket hijacking).

```js
// VULNERABLE: any origin may connect
const wss = new WebSocketServer({ port: 8080 });

// SECURE: allow-list the Origin, and authenticate with a token, not just the ambient cookie
const ALLOWED = new Set(['https://app.example.com']);
const wss = new WebSocketServer({
  port: 8080,
  verifyClient: ({ origin }) => ALLOWED.has(origin),
});
```

Check: Origin allow-list on the handshake, authentication on the handshake (a token or a short-lived ticket, not a token in the query string that ends up in logs), a max message size (`maxPayload`), a connection limit per user, ping and idle timeouts, and per-message authorization if one socket carries several resources. Socket.IO: check `cors.origin` is not `*` with credentials.

## 6. Server-Sent Events and long-poll

Each open stream holds a connection, memory and often a database listener.

- Cap concurrent streams per user and in total.
- Set a maximum lifetime and an idle timeout. Clients reconnect.
- Re-authenticate on reconnect. Treat `Last-Event-ID` as untrusted: bind it to the same principal and filter, and authorize replayed events like live ones.
- Bound the replay buffer, and drop slow consumers instead of buffering for them without limit.
- Disable proxy buffering deliberately, and remember that each stream pins a worker in thread-per-request servers.

## Audit checklist

1. Every hop has an authenticated, encrypted channel (TLS or mTLS). Plaintext is only to localhost or a mesh sidecar.
2. The caller identity is taken from the channel or a verified token, never from the message body.
3. Auth covers every RPC method and stream, including health and reflection. Reflection is off in production.
4. Brokers: no default credentials, TLS on, ACLs per service, topics not shared across tenants.
5. Consumers authenticate the producer and treat bodies as untrusted input. No unsafe deserialization.
6. Handlers are idempotent, and acknowledgement follows the commit.
7. Webhooks: raw-body HMAC, constant-time compare, timestamp window, event ID de-duplication.
8. WebSocket handshake checks Origin and authenticates. Message size and connection counts are capped.
9. SSE and long-poll have stream caps, lifetimes and replay binding.
10. Proxy and back-end versions and framing config checked for CL/TE disagreement.

## Severity

| Severity | Condition |
|----------|-----------|
| Critical | Unauthenticated broker or RPC that can read or change data, or a missing webhook signature on a payment or provisioning event |
| High | Plaintext gRPC or broker traffic between hosts with sensitive data; WebSocket without Origin check on an authenticated session; request smuggling confirmed |
| Medium | Non-constant-time compare or no replay window; reflection on in production; caller identity taken from the body behind mTLS |
| Low | Hardening: missing caps on streams, missing idempotency keys where side effects are naturally safe |

Partly based on cloudflare/security-audit-skill (MIT), skills/security-audit/PROTOCOLS-RPC-AND-MESSAGING.md
