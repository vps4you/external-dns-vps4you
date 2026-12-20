# external-dns-vps4you

Zero-dependency Go 1.24 Kubernetes [`external-dns`](https://github.com/kubernetes-sigs/external-dns) webhook provider backed by the **VPS4You REST API v2**.

## Endpoints

Implements the `application/external.dns.webhook+json;version=1` protocol:

- `GET /` — Negotiates domain include/exclude filter.
- `GET /records` — Lists mutable DNS records across allowed active zones (excludes `NS` and `SOA`).
- `POST /records` — Applies `create`, `updateOld`/`updateNew`, and `delete` changes (strict `2 MiB` body limit, ignores protected `NS`/`SOA` mutations).
- `POST /adjustendpoints` — Normalizes DNS names/types, drops protected `NS`/`SOA` records, and clamps TTLs to `60..86400`.
- `GET /healthz` — Separate health/readiness listener defaulting to `127.0.0.1:8080`.

## Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `VPS4YOU_API_TOKEN` | Yes | — | Scoped API token (`dns_acme` preset: `dns:read`, `dns:write`, `domain:read`, `allow_destructive: false`). |
| `VPS4YOU_API_URL` | No | `https://vps4you.hu/api/v2` | API v2 base URL. |
| `WEBHOOK_ADDR` | No | `127.0.0.1:8888` | Webhook HTTP bind address. |
| `HEALTHZ_ADDR` | No | `127.0.0.1:8080` | Healthz HTTP bind address. |
| `DOMAIN_FILTER` | No | *(all active zones)* | Comma-separated allowed domain suffixes. |
| `EXCLUDE_DOMAINS` | No | *(none)* | Comma-separated excluded domain suffixes. |
| `DEFAULT_TTL` | No | `300` | Default TTL when endpoint omits TTL (`60..86400`). |
| `DRY_RUN` | No | `false` | Log planned mutations without modifying DNS. |
| `VPS4YOU_HTTP_TIMEOUT` | No | `30s` | API v2 HTTP timeout. |
| `VPS4YOU_ALLOW_INSECURE_HTTP` | No | `false` | Allow non-HTTPS non-loopback URLs (testing only). |

## Deployment

See [deploy/kubernetes.yaml](deploy/kubernetes.yaml) for a hardened non-root sidecar Deployment (`runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, dropped capabilities).

Build locally:

```bash
go build ./cmd/external-dns-vps4you
```

Or container image:

```bash
docker build -t ghcr.io/vps4you/external-dns-vps4you:latest .
```

## Development

```bash
go vet ./...
go test -race -v ./...
go build ./...
```

## License

MIT — see [LICENSE](LICENSE).
