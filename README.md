# hjlab-secure-worker

Cloudflare Worker for `tunnel.hjlab.biz/secure`, protected by Cloudflare Access.

| Path | Response |
|---|---|
| `/secure` | HTML: `${EMAIL} authenticated at ${TIMESTAMP} from ${COUNTRY}`, where `${COUNTRY}` links to `/secure/${COUNTRY}` |
| `/secure/${COUNTRY}` | The country's flag, read from a **private** R2 bucket, returned with its image `Content-Type` (`image/svg+xml`) |

## How it works

```
Browser → Cloudflare edge → Access (login: GitHub SSO or one-time PIN)
                          → Worker (route: tunnel.hjlab.biz/secure*)
                              ├─ /secure            → identity page
                              └─ /secure/{COUNTRY}  → R2 binding FLAGS → flag image
```

- **EMAIL**: from the Cloudflare Access JWT (`Cf-Access-Jwt-Assertion`). When `TEAM_DOMAIN` and `POLICY_AUD` are set, the Worker verifies the JWT signature (RS256, Access public keys from `/cdn-cgi/access/certs`), audience, issuer and expiry before trusting it.
- **TIMESTAMP**: the JWT `iat` claim, i.e. when Access authenticated the user (ISO 8601, UTC).
- **COUNTRY**: `request.cf.country`, the visitor's country as seen by Cloudflare.
- **Flags**: stored as `<cc>.svg` (lower case) in the private R2 bucket `hjlab-flags`; the bucket has no public access and is reachable only through the Worker binding.

## Setup

```bash
npm install
npx wrangler login

# 1. Private R2 bucket
npx wrangler r2 bucket create hjlab-flags

# 2. Upload flags (flag-icons, MIT license)
powershell -ExecutionPolicy Bypass -File ./scripts/upload-flags.ps1        # common countries
powershell -ExecutionPolicy Bypass -File ./scripts/upload-flags.ps1 -All   # every country

# 3. (Recommended) fill TEAM_DOMAIN and POLICY_AUD in wrangler.toml

# 4. Deploy
npx wrangler deploy
```

## Test

```bash
# Expect a redirect to the Access login page when not signed in
curl -sI https://tunnel.hjlab.biz/secure

# After signing in through a browser:
#   https://tunnel.hjlab.biz/secure      → identity sentence with a country link
#   https://tunnel.hjlab.biz/secure/KR   → flag (Content-Type: image/svg+xml)
```

Flag images: [flag-icons](https://github.com/lipis/flag-icons) (MIT License).
