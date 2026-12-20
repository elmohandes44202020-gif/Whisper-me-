# Whisper me · وشوشة

Starter project for a private, one-to-one text chat: a FastAPI backend for Faable Deploy and a native Android app. The Android client encrypts each message on the device before sending it to the API.

## What is included

- `main.py`, `requirements.txt`, `runtime.txt`, `Procfile`, and `faable.json` for the Faable Python buildpack.
- PostgreSQL-backed users and encrypted message records. Local development can use SQLite.
- Username/password accounts; optional invite-only registration through `REGISTRATION_CODE`.
- Sent/delivered/read receipts and last-seen/online presence. This build does not include push notifications while the app is closed.
- Android app source under `android/`, plus a GitHub Actions workflow that builds an installable debug APK.
- **Version 1.3.0:** chat search by username or decrypted latest-message preview, long-press-to-copy message actions, visible loading and retry states, and a jump-to-latest button when new messages arrive while reading older ones. It also includes the 1.2.0 chat previews, timestamps, unread badges, delivery/read states, and presence indicators.
- The app asks for your deployed server URL the first time it opens; you do **not** need to rebuild it for your Faable URL.

## Important privacy and security limits

This is an MVP, not an audited secure messenger. It uses **AES-256-GCM** for message contents and wraps each message key separately to the sender and recipient using **RSA-OAEP/SHA-256**. The server stores ciphertext, public keys, usernames, timestamps, and routing metadata; it does not receive message plaintext or private keys. Passwords are stored as Argon2 hashes.

Please keep these limits in mind before sharing it widely:

1. There is no forward secrecy, multi-device key synchronization, key backup, voice/video calling, or attachment support.
2. The private key is kept in Android app storage protected by Android Keystore. If app data is erased or the phone is lost, old messages cannot be recovered. Replacing a lost key lets the account send/receive new messages but cannot decrypt its old messages.
3. A server could substitute a contact's public key. The chat screen includes fingerprints; compare the full fingerprints with the other person over a separate trusted channel before relying on identity verification.
4. Use HTTPS in production. Do not expose the service with a weak `JWT_SECRET`. Set a `REGISTRATION_CODE` if only people you invite should create accounts. Add backups, monitoring, rate limits, and a security review before real-world use.
5. The client checks messages every few seconds rather than holding a WebSocket open. The first request after Faable has put an idle app to sleep can take longer.

## 1. Create a PostgreSQL database

Faable runs the web service, but its app filesystem is ephemeral and it does not provide a database beside a repository deployment. Use a managed PostgreSQL database (for example, a provider with an EU region) and keep its connection string private. Faable's database guide explains the external-database setup: <https://faable.com/docs/deploy/guides/databases>.

## 2. Deploy the backend to Faable from GitHub

1. Create a GitHub repository and upload the contents of this project. Keep `main.py` and `requirements.txt` in the repository root.
2. In Faable, create an app and link that GitHub repository. Faable detects the FastAPI app; `faable.json` explicitly selects the Python buildpack and uses Faable's injected `$PORT`.
3. In the Faable app's environment variables/secrets, set:
   - `DATABASE_URL` — your managed PostgreSQL connection string.
   - `JWT_SECRET` — a new random secret (at least 32 characters). Generate one locally with `python -c "import secrets; print(secrets.token_urlsafe(48))"`; do not put it in GitHub.
   - `REGISTRATION_CODE` — optional. If set, users must enter this code on the app's registration screen. Leave it unset/empty to allow open registration.
   - `TOKEN_TTL_DAYS` — optional; defaults to 14.
4. Deploy. Your backend URL will look like `https://your-app-name.faable.link`. Check `https://your-app-name.faable.link/healthz` for `{"ok":true}`.

Faable's FastAPI deployment guide: <https://faable.com/docs/deploy/guides/guide-fastapi>.

## 3. Install or build the Android APK

### Download the APK from GitHub Actions

After pushing the project to GitHub, open **Actions → Build Android APK → Run workflow** (or wait for a push build). Download the `Whisper-me-debug-APK` artifact and extract `app-debug.apk`.

### Build locally

Install JDK 17 and Android SDK Platform 35, then run:

```bash
cd android
./gradlew assembleDebug
```

The APK is created at `android/app/build/outputs/apk/debug/app-debug.apk`. It is a debug-signed APK suitable for testing and direct installation; Play Store release signing is a separate step.

### First launch

1. Open the APK and enter the Faable URL, including `https://`.
2. Create an account (use the optional registration code if the server owner configured one) or log in.
3. To start a chat, enter the other person's exact username. They also need an account on the same server.
4. Use the lock/fingerprint button in a chat to compare fingerprints out-of-band.

### Updating from an earlier APK

Install the new APK over the existing app. **Do not uninstall the old app or clear its data**: the private encryption key is stored locally, and deleting app data would make older encrypted messages unreadable. If you use an existing Faable deployment, publish this project's updated `main.py` to its connected GitHub repository and let Faable redeploy it; the new chat summaries, read receipts, and presence fields need the updated backend. No Firebase or push-notification setup is required.

## Local backend development

```bash
cd whisper-me
cp .env.example .env
```

Put a random value of at least 32 characters in `JWT_SECRET` in `.env`, then:

```bash
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --reload
```

For the Android emulator, the local API URL is `http://10.0.2.2:8000`; the app only permits that HTTP address for local testing. For production, use the HTTPS Faable URL.

## API overview

- `POST /api/auth/register` and `POST /api/auth/login`
- `GET /api/me`, `PUT /api/me/public-key`, and `POST /api/presence`
- `GET /api/users/by-username/{username}`
- `GET /api/chats` and `GET /api/chats/{peer_id}/messages?after_id=0`
- `POST /api/chats/{peer_id}/read` and `GET /api/chats/{peer_id}/receipts`
- `POST /api/messages`
- `GET /healthz`

All chat endpoints require `Authorization: Bearer <token>`. Message API fields contain Base64-encoded ciphertext, nonce, and the two encrypted message-key envelopes.
