# Contributing to klem

Thanks for helping lock down MCP tool schemas in CI.

## Local Setup

Requires Node.js >= 20.0.0.

```bash
npm ci
npm run typecheck
npm run build
npm test
```

## Development Workflow

We follow test-driven development for every SSRF check, transport, linter rule, preflight probe, and diff tier:

1. Write a failing test in `test/` asserting the target behavior.
2. Implement the minimal code in `src/` to pass.
3. Run the full verification suite:
   ```bash
   npm run typecheck && npm run build && npm test
   ```

## Pull Request Checklist

- All tests run 100% offline using ephemeral `127.0.0.1` servers (`port: 0`) and local fixture scripts.
- Zero skipped tests, zero TypeScript suppressions, zero warnings.
- Auth headers are read strictly via `--header-env` and never serialized to lockfiles, stdout, or SARIF.
- Relative TypeScript imports use explicit `.js` extensions (`NodeNext` ESM).
