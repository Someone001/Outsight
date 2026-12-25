# Contributing to OUTSIGHT

Thank you for contributing to OUTSIGHT!

## Project Principles

- **Zero paid dependencies or required API keys** for core functionality.
- **No fabricated or mock data** in production code paths.
- **Honest observations**: never treat timeouts, errors, or unavailable external sources as proof of absence.
- **Defensive by default**: never weaken scope checks, DNS TXT verification, SSRF/DNS-rebinding protections, or conservative rate limits.

## Development Setup

```bash
# Backend
cd backend
python -m pip install -e ".[dev]"
python -m alembic upgrade head

# Frontend
cd ../frontend
npm install
```

## Running Tests & Build Checks

```bash
# Backend unit and integration tests
cd backend
python -m pytest -v

# Frontend unit tests and production build
cd ../frontend
npm test
npm run build
```

All tests must use controlled local servers, isolated temporary SQLite databases, or mocked transports — never rely on third-party external domains as the sole test environment.

## Coding Standards

- **Backend (Python 3.12+):** Type-annotated functions, Pydantic schemas for API boundaries, SQLAlchemy ORM with bound parameters only, explicit error handling and structured logging, minimal changes focused on the task.
- **Frontend (TypeScript/React):** Strict typing (`tsc -b`), reusable UI components, explicit loading/empty/error states, no hardcoded metrics or fake data.
- **Documentation:** Update relevant files in `docs/` and `CHANGELOG.md` whenever APIs, configuration, or user workflows change.

## Pull Request Guidelines

1. Keep pull requests focused on a single logical change.
2. Fill out the checklist in [.github/pull_request_template.md](.github/pull_request_template.md).
3. Include regression tests for bug fixes and security hardening.
4. Never commit `.env` files, SQLite databases (`*.db`), verification tokens, or build artifacts (`frontend/dist/`).

By participating in this project, you agree to abide by the [Code of Conduct](CODE_OF_CONDUCT.md).
