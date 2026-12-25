# Publish Project Ripple on PythonAnywhere

This is a no-cost route to a public `https://<username>.pythonanywhere.com` demo URL. PythonAnywhere currently lists a free account with one web app, 512 MiB storage and 100 CPU seconds per day; new free web apps expire after one month. That is suitable for a short evaluation, not a permanent public service. See the current [plan limits](https://help.pythonanywhere.com/pages/FreeAccountsFeatures/) before relying on the URL.

## Deploy steps

1. Create or sign in to a PythonAnywhere account. Keep the account password private; the site itself will use a separate Ripple admin password.
2. In **Files**, upload `project-ripple.zip` and extract it into `/home/<username>/project-ripple` so `app.py`, `templates/`, `static/` and `requirements.txt` sit directly in that folder.
3. Open a Bash console and create a virtual environment using the Python version selected for the web app. For Python 3.12, for example:

   ```bash
   mkvirtualenv --python=/usr/bin/python3.12 ripple-venv
   pip install -r /home/<username>/project-ripple/requirements.txt
   ```

4. In **Web**, add a new app with **Manual configuration** and the same Python version. Set its virtualenv to `/home/<username>/.virtualenvs/ripple-venv`.
5. Open the WSGI configuration file linked from the Web tab. Replace its contents with `deployment/pythonanywhere_wsgi.py`, then replace `YOUR_USERNAME`, the admin password placeholder and the session-secret placeholder. Use two different long random values. The WSGI file is private to your hosting account; never put those values in a public repository.
6. Set the app's working directory to `/home/<username>/project-ripple`. In the **Static files** section, add `/static/` mapped to `/home/<username>/project-ripple/static/`.
7. Reload the app from the Web tab. Open `https://<username>.pythonanywhere.com/health`; it should return `{"status":"ok",...}`. Then visit the root URL. Visitors sign in or create an email-and-password account before using the site. After signing in, a user can add a passkey from **My Reports** and use it on later visits. The WSGI template configures WebAuthn for the PythonAnywhere HTTPS hostname; if you use a custom domain, set `RIPPLE_WEBAUTHN_RP_ID` to that hostname and `RIPPLE_WEBAUTHN_ORIGIN` to its exact `https://` origin. **My Reports** only shows the signed-in reporter's own submissions. Use the separately configured Ripple admin password for Administration.

SQLite, reporter email addresses and password hashes, and uploaded photos are stored under `/home/<username>/.local/share/project-ripple`, outside the code folder, so re-uploading the site code does not replace them. Passwords are not stored in plain text. Export a backup before replacing the whole account or allowing the free web app to expire.

The map tiles, chart library, fonts and location search are loaded by the visitor's browser from public services; the Flask server does not need to call those services. PythonAnywhere's free account restricts outbound connections made by Python code, but this demo's server-side routes do not make external API calls.

Passkeys use the browser's WebAuthn support and the phone or computer's own authentication prompt. Ripple stores the public passkey credential needed to verify a sign-in, not a fingerprint or face scan. On phones, open the public HTTPS URL in Safari or Chrome; a local `file://` preview cannot complete passkey registration or sign-in.
