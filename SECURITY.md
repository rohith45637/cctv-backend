# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **CCTV Security Intelligence Backend** (`cctv-backend`), please report it responsibly via email rather than opening a public issue.

- **Contact:** [rohiithsaravanakumar@gmail.com](mailto:rohiithsaravanakumar@gmail.com)
- **Repository:** `https://github.com/rohith45637/cctv-backend`

Please include:
1. Affected route, service, or database model.
2. Reproduction steps or minimal test case.
3. Expected vs. observed behavior and impact assessment.

## Deployment & Secret Hygiene Notes

- **Never commit `.env` or local SQLite databases (`*.db`)** to version control.
- **Rotate `JWT_SECRET` before any non-local deployment:** Earlier commits on `main` tracked a development `.env` file matching `.env.example`. Always generate a fresh 64-character random secret (e.g., `openssl rand -hex 32`) and set `APP_ENV=production` and `DEMO_MODE=false` outside local development.
- **Production Enforcement:** `Settings.validate_jwt_secret` enforces non-default secrets of at least 32 characters when `APP_ENV=production`.
