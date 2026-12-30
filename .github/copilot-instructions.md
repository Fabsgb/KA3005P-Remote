# Repository guide

## Build, run, and checks

- Install application and test dependencies with `python3 -m pip install -r requirements.txt httpx`. Running the service also requires the external `fabs_lib_common` library documented in `README.md`.
- Start the service with `python3 app.py`; use `python3 app.py --help` for serial, network, limit, HTTPS, sampling, and file-location options.
- Run the full hardware-mocked suite with `python3 -m unittest discover -s tests -v`. Run one test with, for example, `python3 -m unittest tests.test_app.TestHardwareLimits.test_command_format_exact -v`. Tests mock the PSU and use temporary files; they do not require real hardware.
- There is no separate build step or repository-configured linter.

## Architecture

- `app.py` is both the FastAPI application and CLI entry point. It owns Korad serial I/O, profiles/settings, authentication, request guards, JSON API routes, and CSV recordings.
- `PSU` serializes each device command and enforces the inter-command delay; commands have no line ending. The FastAPI lifespan starts a sampler thread that refreshes cached readings and in-memory history and supplies samples to the CSV recorder. API handlers read that cache or use the same serialized PSU connection.
- `config.json` stores named profiles and the active profile; loading also migrates the earlier flat settings format. Startup reads live voltage/current setpoints and preserves them and the output state; it restores saved protection thresholds and beeper settings. Switching profiles applies their saved settings without changing output state. `auth.json` and CSVs in `recordings/` are runtime data.
- `index.html` is served with `static/script.js` and `static/style.css`; the JavaScript calls the JSON API and the frontend has no build step or UI framework. The server versions CSS/JS URLs with an asset hash and applies a same-origin Content Security Policy, so keep scripts and styles external.

## Repository-specific conventions

- Keep API request models strict (`extra="forbid"`), validate ranges at the server boundary, and report API errors with FastAPI `HTTPException`; browser POST requests send JSON and display the response `detail`.
- Preserve the existing locks around shared sampler, history, recorder, profile, and authentication state. Multi-command settings/output operations use `WRITE_LOCK` so competing changes cannot interleave.
- Keep serial command formatting and device limits aligned across PSU calls, API validation, profile loading, and the UI. OVP/OCP thresholds cannot be queried over the serial command protocol; cache values set by the app and persist them with profiles.
- UI controls are wired by element IDs in `index.html` and `static/script.js`; keep IDs and API payload/response shapes in sync. Avoid inline scripts, styles, and event handlers to remain compatible with the CSP.
- Treat `config.json`, `auth.json`, and `recordings/` as runtime state. Do not use or overwrite the checked-in/runtime profile data as test fixtures; tests should isolate file state in temporary directories.

## Optional agent tooling

- MCP servers, language servers (LSP), and Copilot skills are optional assistant/IDE tooling, not application dependencies. Use an already available relevant tool when possible; do not add project configuration or install anything just because a tool is unavailable.
- For browser-platform behavior or compatibility questions about this UI, use the MDN MCP server when available: search for the relevant feature, read its MDN documentation as needed, and query Browser Compatibility Data for the actual HTML, CSS, or JavaScript features used. Report important browser/version caveats; MDN data does not replace testing the rendered app.
- If a missing tool would materially help, explain what it enables and ask the user before installing packages, downloading or running setup code, changing server/skill configuration, or editing any files for setup. Confirm whether the configuration should be personal to the user's Copilot/IDE or shared in this repository before making changes.
- After approval, use the current official setup instructions for the user's specific Copilot client and environment; MCP, LSP, and skills have different setup paths. Avoid guessing configuration formats or placing machine-specific settings in the repository. Verify the tool is available after setup.
- If setup is not available from the current session, tell the user which tool is needed, why, and provide the applicable official installation/configuration steps for their client. Ask them to enable it and retry; do not silently substitute unrelated tools or claim it is installed.
- For this web UI, Playwright can help with browser checks. Pyright can help with Python code intelligence. MDN can help with web-platform documentation and compatibility. These are optional; there is no repository-configured MCP server, LSP, or skill requirement.

If you notice that the `README.md` is outdated, due to changes to the project, update only the nesecary part and keep the old style, while ensuring that it is up-to-date.

When significant project changes affect these commands, architecture, or conventions, refresh this file by re-reading the relevant source and project documentation and updating the affected guidance. Keep this refresh instruction when editing the file.
