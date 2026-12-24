# Routy McRouteface
Routy McRouteface is a speedy little Edge Proxy with deny list IP blocking and SSL integration with Let's Encrypt.

## Installation
#### Ubuntu
You should be able to simply run `sudo make install`.

This will install the binary to `/usr/local/bin` and configure a deamon for you.

#### Everyone Else
```bash
go build . -o routy
sudo mv routy /usr/local/bin
sudo chgrp www-data /usr/local/bin/routy
sudo chmod g+x /usr/local/bin/routy
```
If your user does not have permission to run servers on ports 80 and 443:
```bash
sudo @iptables -A INPUT -p tcp --dport 80 -j ACCEPT
sudo @iptables -A INPUT -p tcp --dport 443 -j ACCEPT
```
NOTE: If you already have wildcard SSL certificates from Let's Encrypt, copy them into either `/var/routy/certs` or `$HOME/routy/certs`.

## Configuration And Logs
All configuration and log files are found in either `/var/routy` or `$HOME/routy`.
* access.log:           The log file for all incoming requests
* certs:                Directory containing the Let's Encrypt certificates
* cfg.yaml:             Basic configuration file for Routy
* denyList.json:        list of IP addresses to deny access to routes
* events.log:           The log file for all server events and information

### cfg.yaml
The cfg.yaml file contains the configuration for the base hostname and subdomains. A typical configuration including a configuration for a websocket looks like this:
The example includes one WebSocket route with a dedicated listener.
```yaml
domains:
  - name: example.com
    paths:
      - location: /
        target: http://127.0.0.2:8080
        upgrade: false
    subdomains:
      - name: foo
        cors:
          allowOrigins: ["https://app.example.com"]
          allowMethods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"]
          allowHeaders: ["Content-Type", "Authorization"]
          exposeHeaders: ["X-Request-Id"]
          allowCredentials: true
          maxAge: 600
        paths:
          - location: /
            upgrade: false
            target: http://127.0.0.1:8081
          - location: /ws
            upgrade: true
            target: ws://127.0.0.1:1234
            listenPort: 9000
  - name: anotherexample.com
    subdomains:
      - name: flip
        paths:
          - location: /
            upgrade: false
            target: http://192.168.0.2
      - name: flop
        paths:
          - location: /
            upgrade: false
            target: https://192.168.0.6:8443

# Optional raw TLS passthrough routes. These share :443 with Routy's
# normal managed HTTPS routes. Routy reads the TLS SNI hostname and
# proxies the encrypted stream without terminating TLS.
tlsRoutes:
  - host: vault.example.com
    target: 10.0.0.20:443
  - host: mqtt.example.com
    target: tls://10.0.0.30:8883
```

### Configuration validation

Routy requires a readable, nonempty configuration containing at least one
route. Unknown or duplicate YAML fields, multiple documents, invalid targets,
conflicting hostnames and shadowed paths fail startup. Hostnames are normalized
to lowercase; use literal path prefixes, ordered most-specific first.
Use http/https targets for ordinary HTTP routes and ws/wss with a distinct
nonreserved listenPort for WebSocket routes. Until the dedicated WebSocket listener is isolated, configure at most one
WebSocket route. Obvious loopback targets into Routy’s own listeners are
rejected.
Raw TLS targets accept a TCP hostname or address (default port 443), with
optional tcp:// or tls:// prefix. Do not configure both managed and
passthrough routes for the same hostname.
The deny list is optional only when absent; malformed, unreadable or broken
configuration files fail startup rather than silently weakening policy.

### Upstream transport

The configured target URL selects the actual upstream host, port, path,
and TLS verification identity. Routy preserves the configured public
hostname as the outgoing HTTP Host header. HTTPS upstreams use normal
certificate validation and negotiate HTTP/2 when supported; plain HTTP
uses HTTP/1.1. HTTP/1 routes share bounded idle connection caches per protocol policy
(100 idle connections per policy, 16 per upstream); HTTP/2 uses its own
idle expiry. All modes have independent context-aware dials. Environment proxy variables do not redirect configured backend traffic.

Optional per-path `upstreamProtocol` values: `auto` (default, HTTP/1 or
negotiated TLS HTTP/2), `http1` (force HTTP/1), `h2` (require TLS HTTP/2
with ALPN and normal certificate validation), and `h2c` (prior-knowledge
plaintext HTTP/2, only explicit private or loopback IP literal HTTP targets).
Explicit h2 and h2c do not downgrade. Use h2c only on a trusted network;
it provides no transport encryption or peer authentication.

### CORS policy

When a subdomain configures CORS, Routy owns the response's CORS headers;
upstream CORS headers are discarded. Credentialed requests require explicit
origins (a wildcard with credentials is rejected at startup). Browser
preflights must match the configured origin, method and requested headers.
Ordinary OPTIONS requests continue to the upstream. Without a Routy CORS
policy, the upstream remains responsible for its own CORS headers.

### Connection safety defaults

Routy bounds inbound HTTP/1 header reads and TLS handshakes to 10 seconds,
HTTP keep-alive idle time to 90 seconds, upstream dialing and TLS handshakes
to 10 seconds, and upstream response headers to 30 seconds. It does not
apply a total request/response deadline to streaming HTTP traffic. HTTP/2
uses connection health pings after 30 seconds without a received frame,
with a 10-second ping-response deadline and 30-second no-write-progress
deadline; these are not per-stream header deadlines.

TLS passthrough allows up to 128 concurrent sessions, including connection
establishment. Excess sessions are rejected rather than queued. A
passthrough session closes after five minutes without transferred data in
either direction; a blocked write times out after 30 seconds. Long-lived
protocols should send their normal keep-alive traffic within that idle window.
These are initial safety defaults, not performance-tuned limits.

### Trusted proxies (optional)

By default Routy identifies clients by the immediate socket address. Only configure
`trustedProxies` when Routy receives HTTP or WebSocket traffic through infrastructure
you control:

```yaml
trustedProxies:
  - 192.0.2.10/32
  - 2001:db8:1::10/128
```

Use narrow CIDRs for dedicated proxy hosts, never shared client networks. The first
trusted ingress must discard incoming provenance and set its verified peer address
in X-Forwarded-For; each additional trusted proxy appends its verified immediate
peer. Routy walks from the right through the trusted suffix and rejects missing,
malformed or entirely trusted chains. It rebuilds X-Forwarded-For and X-Real-IP from
the selected client and X-Forwarded-Host/Proto from the actual Routy request.
Restrict backend access to Routy and configure backends to trust only these fields
from Routy. IP addresses are not authenticated user identities. Raw TLS passthrough
uses the socket peer only. Leave this setting unset for direct ingress.

### Deny List
A typical denyList.json file will look like this (literal IPv4 or IPv6 addresses only; malformed entries prevent startup):
```json
[
    "100.15.126.231",
    "100.19.145.164",
    "101.100.139.201",
    "27.33.100.62"
]
```

## License
Licensed under the [MIT License](http://github.com/oorrwullie/routy/blob/master/LICENSE).

### Logging under load

Access and event logs use independent 256-record queues and buffered JSON-line
writers, flushed every second and on clean shutdown. A full queue drops new
records instead of delaying proxy traffic; enqueue-drop counts are reported on
shutdown. Sink failures are reported to stderr on a best-effort bounded queue and
retry after one second. I/O errors
can lose buffered records separately from enqueue drops. Access records store
bounded request metadata and the escaped URL path, without URL queries,
userinfo, Authorization or Cookie headers. Avoid placing credentials in URL
paths or arbitrary diagnostic strings. Each log rotates before exceeding 10 MiB, with three numbered backups
(.1 through .3), oldest replaced first. The active log and newly rotated files
are owner-readable/writable only. Existing oversized logs are preserved as a
backup on the next write and age out through rotation. The data directory and
numbered backup names must be under Routy's exclusive control; do not run an
external rotation process against these files.
