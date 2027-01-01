# KA3005P Remote

Local web control and monitoring for a Korad KA3005P bench power supply over USB serial.

The FastAPI application provides live readings, supply output and protection controls, named save slots, in-memory history, CSV recordings, and login-protected access.

<details>
  <summary><b>DISCLAIMER</b></summary>

  ## ⚠️ Disclaimer & Liability Waiver

  > This project is provided for educated and professional use only. Use with knowledge and caution only.

  * **No Warranty:** The software is provided "as is", without warranty of any kind, express or implied, regarding its correctness, completeness, functionality, or safety.
  * **Full Personal Responsibility:** Use this software entirely at your own risk. You are solely responsible for how it is configured and operated.
  * **Electrical Safety:** Verify hardware limits and settings before enabling output. Incorrect voltage, current, or protection settings can damage equipment or connected circuits.

  ### 🛡️ Limitation of Liability

  The author and contributors assume no liability for direct or indirect damage, equipment damage, data loss, injury, or other consequences arising from the use or operation of this software.
</details>

## Screenshots

<p align="center">
  <img src="screenshots/whole_page.webp" alt="Desktop view of the KA3005P Remote dashboard" width="100%">
</p>

<p align="center"><a href="screenshots/whole_page_mobile.webp">View the full-page mobile layout</a></p>

<table>
  <tr>
    <td width="50%" align="center">
      <img src="screenshots/chart.webp" alt="Live voltage and current history chart" width="100%">
      <sub>Live history chart</sub>
    </td>
    <td width="50%" align="center">
      <img src="screenshots/supply-profiles_1.webp" alt="Supply profile matching the current settings" width="100%">
      <sub>Save and load supply profiles</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="screenshots/supply-profiles_2.webp" alt="Supply profile with different saved settings" width="100%">
      <sub>Review saved settings before loading</sub>
    </td>
    <td width="50%" align="center">
      <img src="screenshots/login.webp" alt="Login screen" width="100%">
      <sub>Login screen</sub>
    </td>
  </tr>
</table>

## Features

| Feature | Description |
| --- | --- |
| Live monitoring | Voltage, current, power, mode, and output state |
| Supply control | Voltage and current setpoints |
| Protection | OVP, OCP, beeper, and configurable protection thresholds |
| Save slots | Named supply settings with automatic active-slot persistence |
| History | Browser charts backed by cached server-side samples |
| Recordings | Configurable CSV sampling and file downloads |
| Authentication | Argon2id account setup and login sessions |
| Network safety | IP allowlists, Host validation, read-only mode, and optional TLS |

## Requirements

- Python 3
- A Korad KA3005P-compatible serial connection
- The packages listed in `requirements.txt`: FastAPI, Uvicorn, PySerial, argon2-cffi, Colorama, Pydantic, and `fuzzy-match`
- `fabs_lib_common`, which supplies the application logging function

Use a virtual environment and install the application dependencies:

```bash
python3 -m pip install -r requirements.txt
python3 -m pip install httpx
```

`fabs_lib_common` must be available on `PYTHONPATH` or vendored into the project.

There is no separate build step.

## Tests

Run the test suite from the repository root:

```bash
python3 -m unittest discover -s tests -v
```

The tests use Python's built-in `unittest` framework and require the application dependencies, including HTTPX for FastAPI's test client. They mock serial hardware and use temporary files, so no power supply or runtime data files are needed.

## Running

Connect the supply by USB and start the server:

```bash
python3 app.py
```

Open `http://localhost:8000` on the server host. The serial port is detected automatically.

At startup, the app reads the supply's actual voltage/current setpoints and output state without changing them. It restores saved protection thresholds and beeper settings, and leaves the output state unchanged. Switching profiles applies their saved settings without turning the output off.

To select a serial port explicitly:

```bash
python3 app.py --serial /dev/ttyUSB0
python3 app.py --serial COM3
```

To see every option:

```bash
python3 app.py --help
```

## First login

If `auth.json` does not exist, the first login creates the account. Initial setup is only accepted from localhost.

- Open `http://localhost:8000` on the server itself, or
- Use an SSH tunnel to connect `localhost:8000` to the server.

The server prints a one-time setup code to its log. Enter that code together with the initial username and password.

After setup, the account is stored as an Argon2id password hash in `auth.json` by default.

Without TLS, passwords and session cookies travel unencrypted. Use the built-in HTTPS options or a TLS-terminating reverse proxy on a network that can reach the server.

For a trusted, isolated network, `--no-login` disables account authentication. Every client passing the IP restrictions can control the supply, so do not use it on an untrusted network.

## Command-line options

| Option | Default | Purpose |
| --- | ---: | --- |
| `--serial PORT` | Auto-detect | Serial device |
| `--baud RATE` | `9600` | Serial baud rate |
| `--gap SECONDS` | `0.06` | Delay between serial commands |
| `--retry-seconds SECONDS` | `5` | Delay before reconnecting after the supply stops responding |
| `--bind ADDRESS` | `0.0.0.0` | Web server bind address |
| `--http-port PORT` | `8000` | Web server port |
| `--allow NETWORKS` | `192.168.178.0/24,127.0.0.1,::1` | Comma-separated allowed client networks |
| `--allow-any` | Off | Allow clients from every network |
| `--trusted-proxy NET` | None | Trusted reverse-proxy address or network; repeat or separate with commas |
| `--proxy-header NAME` | `X-Forwarded-For` | Header containing the real client address from a trusted proxy |
| `--allow-host NAME` | None | Add an allowed `Host` header name |
| `--max-voltage VOLTS` | `30` | Software voltage limit |
| `--max-current AMPS` | `5` | Software current limit |
| `--read-only` | Off | Disable all supply changes |
| `--config FILE` | `config.json` | Supply profile file |
| `--auth-file FILE` | `auth.json` | Account credential file |
| `--no-login` | Off | Disable login authentication; use only on a trusted network |
| `--record-dir DIRECTORY` | `recordings` | CSV recording directory |
| `--record-max-mb MB` | `50` | Maximum size of one recording |
| `--session-hours HOURS` | `12` | Login session lifetime |
| `--ssl-certfile FILE` | None | TLS certificate PEM |
| `--ssl-keyfile FILE` | None | TLS private key PEM |
| `--secure-cookie` | Off | Always mark session cookies `Secure` |
| `--allow-http` | Off | Permit unencrypted HTTP on a non-loopback bind address |
| `--sample-ms MS` | Profile/config value or `250` | Supply polling interval |
| `--status-ms MS` | `1000` | Setpoint and status polling interval |
| `--history-seconds SECONDS` | `300` | In-memory history duration |

The hardware limits are 30 V and 5 A. Software limits must remain within those ranges.

## Read-only mode

For status and history without supply changes:

```bash
python3 app.py --read-only
```

## Network and HTTPS

Binding and client restrictions are separate:

- `--bind` controls where the web server listens.
- `--allow` controls which client networks are accepted.
- `--allow-any` disables the IP restriction and should not be used on an untrusted network.

Override the allowed networks:

```bash
python3 app.py --allow "192.168.1.0/24,127.0.0.1,::1"
```

Serve HTTPS directly:

```bash
python3 app.py \
  --ssl-certfile /path/to/certificate.pem \
  --ssl-keyfile /path/to/private-key.pem
```

For TLS termination by a reverse proxy:

```bash
python3 app.py --bind 127.0.0.1 --secure-cookie \
  --trusted-proxy 127.0.0.1
```

The proxy must overwrite the configured client-address header. Configure `--proxy-header` if the proxy uses a header other than `X-Forwarded-For`, and keep the direct web port unreachable except through the proxy.

## CSV recordings

Start and stop recordings from the web interface. CSV files are written to `recordings/` and include timestamps, voltage, and current according to the selected interval and columns.

A recording stops automatically at `--record-max-mb`. The configured size must be between 0.1 MB and 10,240 MB.

## Runtime files

| Path | Purpose |
| --- | --- |
| `app.py` | FastAPI application, CLI, serial I/O, authentication, save slots, and recording |
| `index.html` | Web interface markup |
| `static/script.js` | Browser API calls and UI behavior |
| `static/style.css` | Interface styles |
| `static/fonts/` | Locally hosted fonts |
| `config.json` | Active save slot and named supply settings |
| `auth.json` | Runtime account credentials |
| `recordings/` | CSV data recordings |

Protect `auth.json` and any configuration or recordings that contain sensitive or operational data. All three runtime locations should be backed up as appropriate.

## Security behavior

- Protected API routes require a valid login session.
- Browser POST requests must use JSON.
- API request models reject unknown fields.
- Login attempts are throttled by client IP.
- Sessions use random server-side tokens and expire after the configured lifetime.
- Host headers and allowed client networks are checked before serving protected resources.
- The HTML uses a restrictive same-origin Content Security Policy.

Use TLS and a narrow `--allow` setting before exposing the interface beyond a trusted network.

## Repositories

- [GitHub](https://github.com/Fabsgb/KA3005P-Remote)
- [Codeberg](https://codeberg.org/Fabsgb/KA3005P-Remote)

## License

This project is licensed under the GNU Affero General Public License v3.0 or later.

Fonts: Sora, Figtree, and Martian Mono (SIL OFL 1.1); see `static/fonts/*/OFL.txt`.
