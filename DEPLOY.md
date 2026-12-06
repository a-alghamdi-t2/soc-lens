# Deploying soc-lens

soc-lens has two parts. Both run from the same folder and read the same `.env` file:

- **Web app**: the pages people open at `https://ds.t2.sa/soclens`. It runs behind Nginx.
- **Collector**: reads Kaspersky Security Center (KSC), saves events, runs the agent and runs actions.

They share one PostgreSQL database.

The steps below are for a Linux server and use `/opt/soc-lens` as the folder.

## 1. What the server needs

- Python 3.11 or newer
- PostgreSQL 14 or newer, on the same server
- Nginx, already serving `https://ds.t2.sa`
- Network access to KSC on port **13299**, and to `api.groq.com` on port 443
- Two files copied from the KSC server:
  - `KlAkOAPI.tar.gz`: Kaspersky's Python library, from the KSC install folder
  - `klserver.cer`: KSC's certificate, from the KSC install folder (`Cert\klserver.cer`)

## 2. Put the project in place

```bash
sudo mkdir -p /opt/soc-lens
sudo unzip soc-lens.zip -d /opt/soc-lens
cd /opt/soc-lens
mkdir -p certs
cp /path/to/klserver.cer certs/klserver.cer
```

## 3. Install

```bash
cd /opt/soc-lens
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install /path/to/KlAkOAPI.tar.gz
.venv/bin/pip install -e .
```

The web pages are already built (`web/dist`), so Node.js is not needed.

## 4. Create the database

```bash
sudo -u postgres psql
```

```sql
CREATE USER soclens WITH PASSWORD 'choose-a-strong-password';
CREATE DATABASE soclens OWNER soclens;
\q
```

## 5. The `.env` file

Create `/opt/soc-lens/.env` from the example, then set the values below:

```bash
cp .env.example .env
chmod 600 .env
```

### Database and web address

| Name | Value |
|---|---|
| `DATABASE_URL` | `postgresql://soclens:PASSWORD@localhost:5432/soclens` (the user, password and database from step 4) |
| `DATABASE_URL_POOLED` | The same value as `DATABASE_URL` |
| `WEB_PUBLIC_URL` | `https://ds.t2.sa/soclens` (no slash at the end) |

### The other values

| Name | What it is |
|---|---|
| `EVENT_SOURCE` | `kaspersky_api` (reads the real KSC) |
| `KASPERSKY_API_URL` | KSC's Open API address, port 13299, e.g. `https://ksc-server-name:13299`. The name must match the name in the certificate. |
| `KASPERSKY_INSTANCE` | A short name for this KSC server, e.g. `ksc-prod`. Never change it later: every saved event carries it. |
| `KASPERSKY_USERNAME` / `KASPERSKY_PASSWORD` | The KSC account soc-lens signs in with. It needs read rights, plus create, run and delete rights on tasks for actions. |
| `KASPERSKY_CERT_PATH` | `./certs/klserver.cer` |
| `GROQ_API_KEY` | The key for the AI model |
| `GROQ_MODEL` | `openai/gpt-oss-120b` |
| `GROQ_REASONING_EFFORT` | `high` |
| `GROQ_MAX_COMPLETION_TOKENS` | `16384` |
| `WEB_ADMIN_EMAIL` / `WEB_ADMIN_PASSWORD` | The first admin account. Used once, on the first start. The password is then changed in the app. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM` | The mail server for invites and emails. If `SMTP_HOST` is empty, invite links are shown in the app to copy instead. |

## 6. Create the tables

```bash
cd /opt/soc-lens
.venv/bin/python scripts/migrate.py
```

Run this again after every update. It only applies what is new.


Collector options:

- `--every 60`: checks KSC every 60 seconds.
- `--agent`: runs the AI agent.
- `--actions`: reads the action templates from KSC, and starts, follows and cleans up approved actions. To keep soc-lens read-only, remove `--actions`.

Create the user and start both services:

```bash
sudo useradd --system --home /opt/soc-lens --shell /usr/sbin/nologin soclens
sudo chown -R soclens:soclens /opt/soc-lens
sudo systemctl daemon-reload
sudo systemctl enable --now soc-lens-web soc-lens-collector
```

## 7 Check that it works

1. Open `https://ds.t2.sa/soclens` and sign in with `WEB_ADMIN_EMAIL` and `WEB_ADMIN_PASSWORD`.
2. In the top bar, the KSC badge turns green once the collector has saved events.
