# Repository guide

## Build, run, and checks

- Start the service with `python app.py`; use `python app.py --help` to see the CLI options for serial connection, network access, limits, HTTPS, sampling, and file locations.
- There is no build system, dependency manifest, test suite, or configured linter in this repository. No single-test command is defined.
- Python dependencies are imported directly by `app.py`; ask for the project's expected dependency versions before adding or installing dependencies.

## Architecture

- `app.py` is both the FastAPI application and its CLI entry point. It owns Korad serial I/O, settings/profile persistence, login/session handling, JSON API routes, and CSV recordings.
- The `PSU` object serializes access to the supply and enforces a delay between commands; commands are sent without line endings. The FastAPI lifespan starts a background sampler thread. That thread maintains cached device state and in-memory history, and feeds the CSV recorder; request handlers read the cache or use the same serialized PSU connection.
- `config.json` stores the active profile and named profile settings. The loader also accepts the earlier flat settings format. Applying or switching profiles writes hardware settings with output disabled. Account data (`auth.json`) and CSV files under `recordings/` are runtime data, not source.
- `index.html` is the served page; `static/app.js` implements the UI and calls the JSON API; `static/app.css` and `static/fonts/` provide presentation. There is no frontend build step or external runtime UI framework. The server substitutes an asset hash into the HTML and applies a restrictive same-origin Content Security Policy.

## Repository-specific conventions

- Keep API request models strict (`extra="forbid"`), validate ranges at the server boundary, and return errors through FastAPI `HTTPException`. Browser POST calls send JSON and display the API's `detail` message.
- Shared sampler, history, recorder, profile, and authentication state is protected by the existing locks. Preserve those synchronization boundaries when changing background work or routes.
- Keep serial command formatting and device limits aligned across `PSU` calls, API validation, profile loading, and the UI. OVP/OCP threshold values are cached by the app because the supply cannot report them.
- UI controls are wired by element IDs in `index.html` and `app.js`; keep those IDs and API payload/response shapes in sync. Keep scripts and styles in their external files to remain compatible with the CSP.
- There is no repository-provided skills, MCP-server, or LSP setup. Use the Ruff MCP tools (`ruff-check`, `ruff-format`, `ruff-check-ci`) for Python linting/formatting when available. Use the Pyright LSP for Python code intelligence when available. The TypeScript language server can support the JavaScript frontend when configured, but requires a valid TypeScript installation; this workspace currently has none, so initialization fails. Check available tools before requesting setup, and use Playwright when provided for browser checks. If a needed tool is unavailable, explain the project-specific need and ask the user to install or enable it using their Copilot/IDE's supported setup; do not add per-user tool configuration or dependencies without approval.
