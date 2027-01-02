# ThreatNova AI | Incident triage and system monitoring
A local academic project for exploring security alerts. This edition starts with an empty database. Keep the existing project separate.
## Full dashboard on Render

[Deploy the Python app](https://render.com/deploy?repo=https://github.com/Pankajyadavkp/ThreatNova-AI) or run it locally using the steps below. [GitHub Pages](https://pankajyadavkp.github.io/ThreatNova-AI/) serves a separate static incident lab.

* Review the free web service and enter a unique 16–128 character `TN_ADMIN_PASSWORD` in Render only. Never commit it. Open the generated HTTPS address and sign in as `admin`. Add analysts from the admin panel as needed. Use synthetic data only. Only the team workspace is shared.
* Free instances use temporary storage. Restarts, sleep and redeploys can erase incidents, sessions and analysts. The admin is provisioned from the secret at startup. For persistent SQLite use one instance with a persistent disk and set `TN_DB_PATH` to a database file on that disk. Never upload your local user database.
* The monitor measures the Python host. Windows logon counts require local Windows access. Optional SMTP delivery depends on provider support. Automatic redeployment is off. Redeploy manually after updates.
* The cloud entry point is `cloud:create_app()` behind Render HTTPS. Test after installing requirements-cloud.txt with `python -m unittest test_cloud`. Use a dedicated training instance. Login attempts are limited across the instance.


## Sign-in options

* **Try guest demo** opens a fresh temporary workspace with 12 simulated events. Sign out to clear it. Expired guests are cleaned up on a subsequent sign-in. Guests can keep up to 100 events.
* **Create account** creates a personal workspace with room for 2,000 training events. Save the one-time recovery code in a password manager. **Forgot password?** requires your username, the recovery code and a new password. A reset revokes all previous sessions and issues a replacement code. There is no email reset. Lost codes cannot be retrieved.
* **Team** accounts are created by the administrator. Admins and analysts continue sharing the original team incidents. Only administrators see the host monitor and recent login names. Use the hosting environment to change the cloud admin password.
* **Continue with Google** appears once configured. It creates a separate personal account keyed to the verified Google subject. It never merges with password accounts. Use Google for Google account recovery.

## Update an existing Render service

1. Export any incidents you need before deployment. A free service can lose all local changes when it sleeps, restarts or redeploys. Use synthetic data only.
2. Keep the existing admin password. For long-lived accounts, add a private environment variable named `TN_DATABASE_URL` with a dedicated PostgreSQL connection URI from your provider. Use a TLS connection, preferably with certificate verification. A pooled URL is supported. Use an empty database with permission to create tables. Do not use a database containing unrelated tables. Changing databases starts a new workspace. No SQLite data or users are automatically copied. Use provider backups.
3. For Google, create a **Web application** OAuth client in [Google Cloud](https://console.cloud.google.com/auth/clients). Configure the consent screen and test users as needed. Register exactly `https://threatnova-ai-8xjl.onrender.com/auth/google/callback` for this deployment. Substitute the actual service hostname for a fork. Set `TN_GOOGLE_CLIENT_ID` and `TN_GOOGLE_CLIENT_SECRET` in Render. Never put secrets in Git or screenshots.
4. Save variables, then use **Manual Deploy → Deploy latest commit** on the existing web service. Verify guest access in a private browser window. Check a second account sees no guest data. Verify the Google button only after both OAuth variables are set. If the temporary storage warning appears, check the database setting before inviting users.
5. Local use still defaults to SQLite. For optional Google sign-in install requirements-cloud.txt, set the two Google variables and register `http://127.0.0.1:8030/auth/google/callback`. Use the same hostname when visiting the app.

### Verification

Run `python -m unittest discover -s tests` and `python -m unittest test_cloud`. The cloud tests use temporary SQLite files and mock the Google provider. Set `TN_TEST_DATABASE_URL` only for a fresh disposable PostgreSQL database. The tests write data and reset its admin account. Never point the tests at a deployed service's database.

## Windows
Extract the entire archive. Open the ThreatNova folder in VS Code. In PowerShell run ` .\Start.bat ` or double-click Start.bat in Explorer. Use Python 3.11+ and internet for dependency installation. Wait for the server message, then open http://127.0.0.1:8030 in Chrome on the same PC. Leave the terminal running. Stop with Ctrl+C.

For manual setup, run these inside ThreatNova, one at a time.
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe train.py
.\.venv\Scripts\python.exe app.py --port 8030
```

The first registration creates the local admin. Choose a unique practice password of 12–128 characters and a username of 3–32 letters, digits, periods, underscores or hyphens. There is no preset password or email recovery. Admin can register analysts and review successful login timestamps. Admin-created analysts share team incidents. Self-registered members have personal incident lists. Sessions expire after eight hours. Keep this demo on a trusted local computer. It lacks production account recovery, login throttling and HTTPS. Do not publish the database, trained artifacts or credentials.

## Walkthrough
1. Generate 30 demo events. Compare the category ring with the counts.
2. Open Incident history, filter by severity or status, and search the latest 250 matching results. Alerts shows active rows within the latest 250 events. Counts cover the entire database. Refresh clears the alerts view.
3. Review an event, add a note and change its status. Reload to verify persistence.
4. Analyze the bundled sample CSV. The two event models use generated data. Model results describe synthetic holdout performance only.
5. Try the URL demo with https://example.org. Only derived feature flags are transmitted locally. The toy logistic model uses synthetic binary indicators and cannot determine if a URL is safe. Use fake inputs in the local password checker.
6. Open Reports and select Print / Save as PDF, then select Save as PDF in Chrome. Review the printed rows before sharing. CSV exports up to 10,000 latest events.
7. Open About to review architecture and limits. The login screen also has a brief About section.

## Optional email
Admin can manually send aggregate counts to one preconfigured recipient. Disabled by default. Set TN_SMTP_HOST, TN_SMTP_USER (sender address), TN_SMTP_PASSWORD and TN_RECIPIENT as local environment variables before launching. Requires an authorized SMTP SSL server on port 465. No automatic email is sent. Keep secrets out of the source and Git. Email delivery was not tested against a live mailbox.

## Development
In the project environment run `python -m unittest discover -s tests -v`. The tests use temporary databases. Python serves the dashboard, SQLite stores events and accounts, and scikit-learn trains locally. Only load locally generated model files. No live traffic monitoring is included.

## System monitoring
The admin dashboard polls /api/resources about every five seconds while the tab is visible. psutil measures CPU, memory, disk use on the application volume and aggregate network traffic. Transfer rates appear after two samples. The monitor reads the host that launched Python and keeps its latest sample in memory. Pause stops browser polling. These measurements are separate from the simulated incident classifier.

On Windows, a read-only PowerShell query counts successful and failed Security log events (4624 and 4625) in the last five minutes. Counts refresh once a minute on demand and are limited to 1,001 events. Background services also generate logons. An unavailable result can mean the log is restricted. The rest of the dashboard works without audit access. No elevation is required to run the ordinary demo.

## Architecture
- Browser dashboard → Python JSON API → SQLite events, accounts and sessions.
- Seven numeric features → Random Forest class probabilities plus Isolation Forest outlier flag → priority from 0 to 100.
- Local admin monitor → psutil and optional Windows audit counts. It does not feed CPU or memory usage into threat predictions.
- The static docs/ demo uses 32 precomputed synthetic predictions with browser-only review state. Opening docs/index.html is enough for a demo. It has no server credentials, user accounts or live computer data.

## Evaluation and verification
Bundled reference metrics come from 1,800 generated training examples and 600 synthetic holdout examples. Accuracy was 98.0% and macro F1 was 0.9763 in the reference run. A fresh training run may vary with library versions. These scores do not measure effectiveness against real attacks.

Run the eight tests in the virtual environment using `python -m unittest discover -s tests -v`. They cover authenticated API access, roles, logout, monitoring samples, classifications, invalid inputs, batch rollback, triage and CSV exports.

### Manual checks
- Sign in as admin. Wait for two monitor samples, then pause and resume. Check that a separate analyst account has no monitor access.
- Generate demo data. Review an event and reopen its note. Check the donut, light mode, search, CSV and PDF print preview.
- Try an invalid CSV. Confirm the total stays unchanged.
- Check the email function only with a configured test recipient. Browser layout, Windows audit access and external email delivery require verification in your own environment.

## Portfolio demo
For static hosting, publish only the docs directory. Keep the local Python server bound to loopback. Never commit virtual environments, credentials, SQLite databases or real security logs.
