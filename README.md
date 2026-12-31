# Free Fire OB56 JWT API — Vercel-ready

Standalone Vercel Python serverless API. Turns a Garena guest `uid` + `password`
into an OB56 access token + JWT + profile data, using the same live-verified
PK flow and 698-byte GGRE blobs as `craftland.py`.

## Files

- `api/ffjwt.py` — serverless handler + local dev server
- `vercel.json` — rewrites + 30s function timeout / 256 MB memory
- `requirements.txt` — `requests`, `pycryptodome`

## Endpoints

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/api/token?uid=UID&password=PASS` | primary |
| GET | `/api/ffjwt?uid=UID&password=PASS` | direct function path |
| GET | `/api/public/token?uid=UID&password=PASS` | lovable-style alias |
| GET | `/token?uid=UID&password=PASS` | alias |
| POST | `/api/token` | JSON `{"uid":"...","password":"..."}` or form |
| GET | `/health`, `/`, no-param `/api/token` | health JSON |

## Success response

```json
{
  "status": "success",
  "uid": "8639182194",
  "open_id": "32-char-open-id",
  "access_token": "64-char-access-token",
  "token_access": "64-char-access-token",
  "token": "eyJhbGciOiJIUzI1NiIs...",
  "account_id": 19609550709,
  "region": "PK",
  "server": "https://clientbp.ppmainecoonghj.com",
  "nickname": "Fugu0F6K2",
  "account_name": "Fugu0F6K2",
  "expires_in": 28790,
  "platform": 4,
  "release_version": "OB56",
  "client_version": "1.135.11"
}
```

Errors: `{"status":"error","message":"..."}` with 400 (bad input), 401
(grant rejected), 429 (grant rate limit), 403/502 (MajorLogin rejected).

## Local test

```powershell
cd jwt-api-vercel
pip install -r requirements.txt
python api\ffjwt.py
# then:
curl "http://127.0.0.1:8787/api/token?uid=<uid>&password=<password>"
```

## Deploy to Vercel

```powershell
cd jwt-api-vercel
npx vercel login
npx vercel --prod
```

No build command, no environment variables required. Optional overrides:
`FF_LOGIN_URL`, `FF_GOP_URL`, `FF_GAME_VERSION`, `FF_RELEASE_VERSION`,
`FF_VERSION_URL`.

After deploy, your endpoint is:

```
https://<your-project>.vercel.app/api/token
```

## Wire it into craftland.py

`craftland.py` already accepts any token API URL as the primary provider and
still falls back to Sagar FF if it fails.

Windows launcher settings (`launcher-settings.ini`):

```ini
token_api = https://your-project.vercel.app/api/token
token_api_mode = fallback
```

Or run directly:

```powershell
python craftland.py --token-api "https://your-project.vercel.app/api/token"
```

The parser expects `status=success`, `access_token`, `token`, `open_id`;
this API returns exactly that shape.
