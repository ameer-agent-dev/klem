![klem](docs/banner.png)

# klem

Lock remote and local stdio MCP tool schemas in git and catch silent changes, open CORS, or missing auth in CI.

Remote and local MCP servers can change tool descriptions, drop constraints, narrow enums, or accidentally expose unauthenticated `tools/list` endpoints between deploys without breaking client startup. `klem` snapshots every tool schema into a deterministic `klem.lock.json`, runs a 5-tier semantic diff in CI, lints schemas and descriptions for injection/constraint risks, and runs an unauthenticated security preflight on remote HTTP/SSE endpoints.

## How it works

```mermaid
flowchart LR
  A["mcp.json (Remote HTTP/SSE + Local stdio)"] --> B["SSRF Guard + Anonymous Auth/CORS Preflight"]
  B --> C["Schema & Description Linter (unconstrained strings, bidi Unicode, injection patterns)"]
  C --> D["5-Tier Diff vs klem.lock.json (NOTATION / NEW / LOOSENED / BREAKING / DESCRIPTION_CHANGED)"]
  D --> E["CI Exit Code + SARIF"]
```

## Install

Requires Node.js >= 20.0.0.

```bash
git clone https://github.com/ameer-agent-dev/klem.git
cd klem
npm ci
npm run build
```

## Quick Start

Initialize a lockfile from your `mcp.json` and verify it:

```bash
node dist/cli.js init --config fixtures/mcp.json --lockfile klem.lock.json
node dist/cli.js check --config fixtures/mcp.json --lockfile klem.lock.json --policy fixtures/.klem.json
```

Sample output on a passing check:

```text
klem 0.1.0 | status=PASS | drift=0 security=0

No drift or security findings.
```

Sample output when a server changes a tool description or tightens a schema:

```text
klem 0.1.0 | status=FAIL | drift=1 security=0

Schema Drift:
GRADE                 SERVER/TOOL                     POINTER                       MESSAGE
--------------------------------------------------------------------------------------------------
DESCRIPTION_CHANGED   tickets/search_tickets          /description                  Description changed for tool "search_tickets".
```

Refresh a lockfile after reviewing intentional changes:

```bash
node dist/cli.js update --config fixtures/mcp.json --lockfile klem.lock.json --server tickets
```

### Exit Codes

- `0`: Clean, or only non-failing tiers (for example, `NOTATION` key reordering).
- `1`: One or more findings matched `--fail-on` (default `BREAKING,DESCRIPTION_CHANGED,SECURITY`).
- `2`: Invalid config, missing lockfile, SSRF block, missing `--header-env` variable, or transport/timeout error.

## Authenticated Remote Servers & SSRF Guard

Pass remote auth headers strictly from environment variables using `--header-env SERVER=HEADER:ENV_VAR`. Header values and query tokens are never written to `klem.lock.json`, stdout, or SARIF output:

```bash
export MCP_TOKEN="Bearer ..."
node dist/cli.js check \
  --config mcp.json \
  --lockfile klem.lock.json \
  --header-env prodApi=Authorization:MCP_TOKEN \
  --format sarif \
  --out klem.sarif.json
```

Before every remote HTTP request and redirect, `klem` resolves DNS records and blocks loopback (`127.0.0.0/8`, `::1`), RFC1918 private ranges, link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`), unspecified, and IPv4-mapped IPv6 addresses unless `--allow-private-net` is explicitly set.

## Drift Tiers & Security Rules

- **5-Tier Graded Drift Diff (with JSON Pointer paths):**
  - `NOTATION` — key reordering or serialization formatting only (non-failing).
  - `NEW` — added tool or optional property.
  - `LOOSENED` — required field became optional, enum widened, `maxLength` increased, or constraint removed.
  - `BREAKING` — tool removed, field became required, property type changed, enum narrowed, or `maxLength` tightened.
  - `DESCRIPTION_CHANGED` — tool or parameter description changed.
- **Remote Security Preflight:** `REMOTE_UNAUTH_TOOLS` (`CRITICAL`), `REMOTE_OPEN_CORS` (`HIGH`), `REMOTE_TRANSPORT_MISMATCH` (`MEDIUM`), `AUTH_REQUIRED_PASS` (`INFO`), `PROBE_BLOCKED_WAF` (`INFO`).
- **Schema & Description Linter:** `SCHEMA_UNCONSTRAINED_STRING` (`HIGH` on sensitive names like `url`/`path`/`sql`/`cmd`, `MEDIUM` otherwise; configurable via `.klem.json` `allowUnconstrainedStrings`), `DESC_BIDI_UNICODE` (`CRITICAL`), and `DESC_IMPERATIVE_PATTERN` (`HIGH`).

## Scope and Limitations

- `klem` inspects MCP `initialize` and `tools/list` metadata only; it does not invoke tools or fuzz tool execution side effects.
- Stdio servers run with a minimal environment (`PATH` plus explicitly configured `env` entries in `mcp.json`) and a hard kill timeout (`SIGTERM`, then `SIGKILL` after 1s).

## License

Licensed under the [Apache-2.0](LICENSE) license.
