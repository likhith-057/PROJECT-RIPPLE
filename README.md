# Project Ripple

Project Ripple is a Flask and SQLite community intelligence demo. It includes citizen reports, an India-first, world-pannable map, nearby-report clustering, a transparent Ripple Score, an early-warning review queue, and an administrator operations desk.

Every record created for the initial demo dataset is marked **SIMULATED DEMONSTRATION DATA**. The map's score highlights report patterns for human review; it does not predict an event or establish that a public risk is verified.

## Run on Windows

1. Install Python 3.10 or newer from [python.org](https://www.python.org/downloads/windows/) and enable the option to add Python to PATH.
2. Open PowerShell in this folder.
3. Create and activate a virtual environment, then install the requirements:

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt
   ```

4. Start the site:

   ```powershell
   python app.py
   ```

5. Open [http://127.0.0.1:5000](http://127.0.0.1:5000). The terminal prints a generated administrator password for that run. Set `RIPPLE_ADMIN_PASSWORD` to choose a stable password before you start the app again.

The application binds to `0.0.0.0` by default so another device on the same private Wi-Fi network can connect. Find the laptop's private IPv4 address with `ipconfig`, then open `http://<laptop-ip>:5000` on that device. If Windows Firewall asks, allow Python on **Private networks**. This makes the site reachable only on the local network; it does not publish it to the internet.

## Publish for internet access

The project includes a Docker image and Compose setup for a Linux host with Docker. Public access requires a host that provides a public URL and HTTPS. Keep the named `ripple-data` volume attached to the service so SQLite reports and uploaded images survive container restarts and redeploys. The volume should be stored on persistent disk; a temporary container filesystem can lose user reports.

For a short no-cost evaluation, see [`deployment/pythonanywhere.md`](deployment/pythonanywhere.md) and its WSGI template. Its free public web app has a limited storage/CPU allowance and currently expires after one month, so export a backup and choose a persistent host for longer-term public use.

1. Copy `.env.example` to `.env` and set a unique, long `RIPPLE_ADMIN_PASSWORD` and random `RIPPLE_SECRET_KEY`.
2. On a Docker host, start the service with `docker compose up -d --build`.
3. Point the host's HTTPS domain or reverse proxy at port `5000`. Set `RIPPLE_HTTPS=1` in `.env` when the public site is served over HTTPS, then restart the service.
4. Share the host's HTTPS URL. Keep `.env` private and do not commit it.

For a public deployment, choose a provider that supports persistent writable storage for both SQLite and uploaded photos. Keep the project's data directory mounted at `/app/data`, or set `RIPPLE_DATA_DIR`, `RIPPLE_DATABASE`, and `RIPPLE_UPLOAD_DIR` to that provider's persistent storage location. The website uses OpenStreetMap tiles, Nominatim location search, Google Fonts and Chart.js from public CDNs, so those interactive pieces need internet access in the browser. The application itself has no paid API dependency.

## Features

- Reporting form with required-field validation, coordinate entry, current-location helper, OpenStreetMap location search, and optional JPEG/PNG/WebP photo validation (5 MB maximum).
- Sitewide email and password sign-in gate with account creation, a personal My Reports page, and report submission. Passwords are stored as secure hashes; email addresses are kept out of public report data.
- Optional passkey sign-in using the device's Face ID, fingerprint, or screen lock. Users add a passkey from My Reports after signing in once; biometric data stays on the device. Passkeys require a secure HTTPS site (or a local development origin).
- Unique `RPL-YYMMDD-XXXXXX` tracking codes and public status lookup.
- Dynamic dashboard totals, category mix, weekly trend, recent reports and priority clusters.
- India-wide Leaflet map with OpenStreetMap geography, free pan and zoom, category and time filters, incident markers, clustered hotspots, intensity overlay, and hotspot history panel.
- DBSCAN-style neighbourhood clustering: reports within 450 m connect; a cluster needs at least two reports.
- Ripple Score from 0 to 100, made from density (up to 30 points), recurrence across distinct dates (up to 25), severity (up to 20), recency (up to 15), and verified reports (up to 10). Priority bands are Low (0–24), Moderate (25–44), High (45–69), and Critical (70–100).
- Admin sign-in, incident verification, status updates, resolution notes, hotspot verify/dismiss/escalate actions, and activity history.
- SQLite data, local photo storage, health endpoint at `/health`, and container configuration for deployment.

## Data and security notes

- The initial SQLite database is created in `data/ripple.sqlite3`; uploaded images go to `data/uploads/`.
- Set `RIPPLE_DATA_DIR` and `RIPPLE_UPLOAD_DIR` to persistent directories in a hosted environment.
- Set both `RIPPLE_ADMIN_PASSWORD` and `RIPPLE_SECRET_KEY` before exposing the site publicly. The locally generated password is printed to the console and changes on each fresh process unless configured.
- Visitors must sign in or create an account with an email address and a password of at least 8 characters before using the site. My Reports only returns reports linked to the signed-in account. Email is not displayed with public reports; passwords are stored as scrypt hashes. The app does not send verification emails or provide password resets, so use an address you control and keep the password safe.
- Report IDs are unguessable, but the tracking page shows the status and any public resolution note for a supplied ID. Avoid collecting personal or sensitive details in report descriptions.
- Geocoding is provided by the public Nominatim endpoint and is subject to OpenStreetMap's usage policy. Manual coordinates and the browser's location control remain available if search is unavailable.

## Run the feature checks

With the virtual environment active:

```powershell
python -m unittest discover -s tests -v
```

