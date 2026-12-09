# Memory Safety and Local IPC

Two related classes: code that bypasses a language's memory safety, and local interfaces that any
process on the machine can reach.

## Coverage Note

Killchain does not support C or C++, where most memory-safety bugs live. Memory-safety coverage here
is partial. It is limited to `unsafe` code and foreign-function boundaries in the languages killchain
does support (Rust, Go, C#, Java, Python). For C and C++ code, report that it was not audited and
recommend a dedicated tool (compiler sanitizers, fuzzing, a C/C++ analyzer).

Already covered, so not repeated here:
- SA-RS-01 (any `unsafe` block, fn, impl), SA-RS-11 (`mem::forget`), and the raw pointer cast check
- SA-GO-01 (`unsafe` package)
- SA-NODE-04 (`Buffer.allocUnsafe`)
- SA-ANDROID-01 (exported components); see `android-sdk-security.md`
- `rust-security-features.md` and `go-security-features.md` for the language side

For an LLM review of this topic, see SA-LLM-43 in `checkpoints.yaml`.

## Part 1: Memory Safety in Unsafe Code

An `unsafe` block is a promise by the author that a rule holds. Audit the promise, not the keyword.
Find the invariant, then find an input that breaks it.

### Rust

```rust
// VULNERABLE: transmute between types with different layout or validity rules
let n: u32 = unsafe { std::mem::transmute(bytes_from_network) };
let e: MyEnum = unsafe { std::mem::transmute(tag) }; // any tag value is UB

// SECURE: checked conversions
let n = u32::from_le_bytes(bytes_from_network);
let e = MyEnum::try_from(tag)?;
```

```rust
// VULNERABLE: length from the caller, nothing proves the memory is valid
let s = unsafe { std::slice::from_raw_parts(ptr, len) };

// VULNERABLE: set_len exposes uninitialized memory
let mut v = Vec::with_capacity(n);
unsafe { v.set_len(n) };
reader.read(&mut v)?;

// SECURE
let mut v = vec![0u8; n];
reader.read_exact(&mut v)?;
```

Also check: `get_unchecked` on an index from input, `from_utf8_unchecked`, `MaybeUninit::assume_init`
before full initialization, `unsafe impl Send/Sync` on types that hold raw pointers or `Rc`, raw
pointers kept past the lifetime of their owner, integer overflow in size math that feeds `alloc`,
and `Drop` or panic safety (a panic in the middle of an unsafe update leaves broken state).
Regex checkpoint: SA-RS-13 (`mem::transmute`).

### Go

```go
// VULNERABLE: pointer arithmetic through uintptr; the GC may move or free the object
p := unsafe.Pointer(uintptr(unsafe.Pointer(&buf[0])) + offset)

// SECURE
p := unsafe.Add(unsafe.Pointer(&buf[0]), offset) // and check offset < len(buf)
```

Also check: `unsafe.Slice` or `reflect.SliceHeader` with a length from input, `unsafe.String` over a
byte slice that is later modified (breaks string immutability), `sync/atomic` misuse around
`unsafe.Pointer`, and cgo: `C.GoBytes`, `C.CString` without `C.free`, Go pointers stored in C
memory, and `C.memcpy` with an unchecked size. Regex checkpoint: SA-GO-21.

### C#

```csharp
// VULNERABLE: stack allocation sized by the caller, large input overflows the stack
static void Parse(int length)
{
    Span<byte> buf = stackalloc byte[length];
}

// SECURE: stack for small, heap for the rest
static void Parse(int length)
{
    Span<byte> buf = length <= 256 ? stackalloc byte[256] : new byte[length];
}
```

Also check: `unsafe` blocks with pointer arithmetic, `Marshal.Copy`, `Marshal.PtrToStructure` and
`Marshal.AllocHGlobal` with sizes from input, `fixed` buffers, `Unsafe.As` and `MemoryMarshal`
casts, `[StructLayout]` mismatches in P/Invoke, and `SafeHandle` not used for native handles.
Regex checkpoint: SA-CS-13.

### JNI, FFI, ctypes

The boundary is where the managed language's checks stop.

```python
# VULNERABLE: buffer size from the caller, native code writes past it
buf = ctypes.create_string_buffer(64)
lib.read_into(buf, user_len)

# SECURE: pass the real size and check the return value
buf = ctypes.create_string_buffer(64)
n = lib.read_into(buf, ctypes.sizeof(buf))
if n < 0 or n > len(buf):
    raise ValueError("native read failed")
```

Check: declared `argtypes` and `restype` (a missing `restype` truncates a 64-bit pointer to int),
the native size parameter against the real buffer, JNI `GetArrayElements` without `Release`,
`NewStringUTF` on unvalidated bytes, `DirectByteBuffer` addresses kept after free, and any native
library loaded from a path the attacker can write (`LoadLibrary`, `dlopen`, `System.load`).

## Part 2: Local IPC and Desktop Surface

The attacker here is another local process, a web page in the user's browser, or another app on the
phone. Local does not mean trusted.

### Unix Sockets and Named Pipes

```python
# VULNERABLE: any local user can connect, and no peer check follows
sock.bind(SOCK_PATH)
os.chmod(SOCK_PATH, 0o777)

# SECURE: owner only, in a private directory, and check the peer
sock.bind(SOCK_PATH)          # in a 0700 directory such as $XDG_RUNTIME_DIR/app
os.chmod(SOCK_PATH, 0o600)
creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
pid, uid, gid = struct.unpack("3i", creds)
if uid != os.getuid():
    conn.close()
```

```go
// VULNERABLE
l, _ := net.Listen("unix", "/tmp/app.sock")
os.Chmod("/tmp/app.sock", 0777)

// SECURE: private directory, mode 0600
l, _ := net.Listen("unix", filepath.Join(runtimeDir, "app.sock"))
os.Chmod(filepath.Join(runtimeDir, "app.sock"), 0600)
```

Check: sockets or pipes in `/tmp` (another user can pre-create the path), Windows named pipes
without a DACL or with `Everyone` access, a missing `PIPE_REJECT_REMOTE_CLIENTS`, a privileged
daemon that trusts the first message, and a peer uid check done once and then assumed for a
reused connection. Regex checkpoints: SA-PY-27, SA-GO-20.

### Localhost HTTP and WebSocket Servers

```javascript
// VULNERABLE: any web page can call it (fetch to 127.0.0.1), and DNS rebinding bypasses the origin
http.createServer(handler).listen(8765);   // binds all interfaces, no auth

// SECURE: loopback only, a per-session token, and a Host/Origin check
http.createServer((req, res) => {
  if (req.headers.host !== '127.0.0.1:8765') return deny(res);
  if (req.headers.authorization !== `Bearer ${sessionToken}`) return deny(res);
  handler(req, res);
}).listen(8765, '127.0.0.1');
```

A browser lets a page on `evil.example` send requests to `127.0.0.1`. With DNS rebinding the page
also reads the answer. CORS `*` makes it worse. WebSocket handshakes are not covered by CORS, so
check the `Origin` header. Typical targets: dev servers, debug and profiling ports, desktop app
helpers, MCP and agent bridges, and update services.

### Electron

```javascript
// VULNERABLE: page script runs with Node.js access, one XSS is remote code execution
new BrowserWindow({
  webPreferences: { nodeIntegration: true, contextIsolation: false, webSecurity: false },
});

// SECURE
new BrowserWindow({
  webPreferences: {
    nodeIntegration: false,
    contextIsolation: true,
    sandbox: true,
    preload: path.join(__dirname, 'preload.js'),
  },
});
```

```javascript
// VULNERABLE: untrusted URL opens a local file or custom protocol handler
shell.openExternal(url);

// SECURE: allow only https and http
const u = new URL(url);
if (u.protocol === 'https:' || u.protocol === 'http:') shell.openExternal(u.href);
```

Also check: a preload script that exposes `ipcRenderer` or a generic `invoke(channel, ...)` to the
page, `ipcMain` handlers that do not check `event.senderFrame` or the origin, `loadURL` with remote
content, no `will-navigate` or `setWindowOpenHandler` limits, missing CSP, `<webview>` with
`allowpopups`, and the ASAR integrity fuse and `RunAsNode` fuse. Regex checkpoint: SA-JS-21.

### Custom URL Schemes and Deep Links

A scheme like `myapp://` or a universal link is an input from any web page. Check that the handler
validates host, path and parameters, does not run a command or open a file from them, does not
accept a token or auth code on a scheme another app can also register (use claimed https links or
PKCE), and asks the user before a destructive action.

### Android Exported Components

Covered by SA-ANDROID-01 and `android-sdk-security.md`. The extra checks: an exported `ContentProvider`
without a permission (path traversal in `openFile`), an exported activity that forwards an `Intent`
extra into `startActivity` (intent redirection), `PendingIntent` that is mutable and has an empty base
intent, broadcast receivers without a permission, and `WebView` with `addJavascriptInterface`.

### macOS XPC and Privileged Helpers

An XPC service or a `SMJobBless` helper runs with more rights than its caller. Check that the
listener validates the client (audit token and code signing requirement, not just the pid, which can
be reused), that every exposed method treats arguments as hostile, and that the helper does not
accept a path from the client and act on it as root.

## Audit Checklist

- [ ] Every `unsafe` block states its invariant; the invariant holds for attacker-sized input
- [ ] No `transmute` to a type with validity rules, no `set_len` before initialization
- [ ] No uintptr arithmetic through `unsafe.Pointer`; cgo frees what it allocates
- [ ] `stackalloc` and `Marshal` sizes are bounded
- [ ] FFI buffers pass their true size; native libraries load from trusted paths
- [ ] Sockets and pipes are in a private directory, mode 0600 or an owner-only DACL, with a peer check
- [ ] Localhost servers bind loopback, require a token, check `Host` and `Origin`
- [ ] Electron: `nodeIntegration` off, `contextIsolation` on, sandbox on, `webSecurity` on, minimal preload API
- [ ] `shell.openExternal` and deep link handlers allowlist the scheme and validate input
- [ ] Android exported components and XPC listeners authenticate the caller

## Severity Guidance

| Finding | Severity |
|---------|----------|
| Remote page can reach a localhost server that runs commands or reads files | Critical |
| Electron with `nodeIntegration: true` loading remote or user content | Critical |
| Out-of-bounds write or use-after-free in `unsafe` reachable from untrusted input | High to Critical |
| World-writable socket to a privileged daemon, or no peer check | High |
| Exported component or XPC method acting for any caller on a sensitive operation | High |
| `transmute` or `from_raw_parts` where the input is trusted and bounded | Low to Medium |
| `unsafe` block with a sound, documented invariant | Informational |

Say plainly when memory-safety coverage is partial. Do not report a bare `unsafe` keyword as a
vulnerability; show the input that breaks the invariant.

Partly based on cloudflare/security-audit-skill (MIT), MEMORY-SAFETY-AND-BINARY.md and DESKTOP-MOBILE-AND-LOCAL-IPC.md
