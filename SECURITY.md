# Security Policy

## Reporting a Vulnerability

If you discover a security issue in `klem` (such as an SSRF bypass, secret header leak, or stdio environment isolation bypass), report it privately through GitHub's vulnerability reporting flow:

- https://github.com/ameer-agent-dev/klem/security/advisories/new

Please include:
- A minimal reproduction config or test server (redacted of any real tokens)
- The exact `klem` version and Node.js version
- Expected vs actual behavior

Do not open public GitHub issues for unpatched security vulnerabilities. We aim to acknowledge reports within 72 hours.
