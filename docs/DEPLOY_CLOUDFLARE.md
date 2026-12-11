# Putting Costorah on Cloudflare

Two pieces, deployed separately:

| Piece | What it is | Where it runs | Who can use it |
|---|---|---|---|
| Public site | The home page (`src/components/SiteHome.tsx`) plus the explainer pages (`#how-it-works`, `#deploy`, …). Static files. | Cloudflare Pages | Everyone |
| Console | The app you log in to (`console/`). A Node server that talks to the gateways. | Stays on `aineb-gw`, published through a Cloudflare Tunnel | Only the accounts listed in `admin_users` / `viewer_users` |

The console cannot move into Cloudflare Pages or Workers: it holds the gateway tokens and calls the gateways on
their private addresses (10.20.0.x). The tunnel makes an outbound connection from `aineb-gw` to Cloudflare, so the
VM needs no public IP and no open inbound port.

## 1. Public site on Cloudflare Pages

Cloudflare dashboard → Workers & Pages → Create → Pages → Connect to Git → `muhammedimrans/Costorah_AINEB`.

| Setting | Value |
|---|---|
| Production branch | `main` |
| Build command | `npm run build` |
| Build output directory | `dist` |
| Environment variable `NODE_VERSION` | `22` |
| Environment variable `VITE_CONSOLE_URL` | `https://console.<your domain>` (no trailing slash) |
| Environment variable `VITE_SSO_PROVIDER` | `google` (the label on the sign-in button) |
| Environment variable `VITE_CONTACT_URL` | where "Book a demo" goes, e.g. `mailto:you@<your domain>` |

Then Custom domains → add `<your domain>` (and `www` if wanted).

- Without `VITE_CONSOLE_URL` the log-in card says sign-in isn't open yet, so the site can go live before the console.
- `public/_headers` sets security headers on Cloudflare Pages (GitHub Pages ignores it).
- Routing is by hash (`/#how-it-works`), so no rewrite rules are needed.
- The GitHub Pages workflow (`.github/workflows/deploy.yml`) keeps working; turn it off once Pages is live if you
  want a single copy.

## 2. Console through a Cloudflare Tunnel (owners only)

1. Zero Trust → Networks → Tunnels → Create a tunnel (cloudflared) named `aineb-console`. Copy the tunnel token.
2. Public hostname: `console.<your domain>` → service `http://localhost:8080`.
3. Put the token in Secret Manager (never in metadata, the repo or chat):
   `gcloud secrets create aineb-cf-tunnel-token --data-file=-` and paste it there.
4. On `aineb-gw`, run cloudflared as its own systemd unit, reading the token from Secret Manager at start.
5. Update the console's sign-in settings for the new address:
   - Google Cloud console → the OAuth client → add the redirect URI `https://console.<your domain>/api/sso/callback`.
   - Metadata `aineb-console-oidc`: set `redirect_uri` to that same URL; keep `admin_users` to the owners' Gmail
     addresses only. A Google account that isn't listed is refused at sign-in.
   - Metadata `aineb-console-origins`: `https://console.<your domain>`.
   - Set `CONSOLE_PASSWORD_MODE=off`, so the console can only be entered with Google.
6. Recreate the console container so it reads the new settings.

### Optional second lock: Cloudflare Access

Zero Trust → Access → Applications → Self-hosted → `console.<your domain>`, policy "Allow" for the owners' e-mail
addresses. Cloudflare then checks the person before any request reaches the VM, and Google sign-in inside the
console still decides the role. Free for up to 50 users.

## Still to decide

- The domain on Cloudflare.
- Whether to close the IAP / Cloud Shell route once the tunnel works.
