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
| Environment variable `VITE_CONSOLE_URL` | `https://console.costorah.com` (no trailing slash) |
| Environment variable `VITE_SSO_PROVIDER` | `google` (the label on the sign-in button) |
| Environment variable `VITE_CONTACT_URL` | optional; "Book a demo" e-mails costorah@gmail.com when unset |

Then Custom domains → add `costorah.com` (and `www` if wanted).

- Without `VITE_CONSOLE_URL` the log-in card says sign-in isn't open yet, so the site can go live before the console.
- `public/_headers` sets security headers on Cloudflare Pages (GitHub Pages ignores it).
- Pages are real paths (`/how-it-works`, `/follow-a-request`, `/deploy`, `/docs`). The build has no `404.html`, so
  Cloudflare Pages serves `index.html` for every path and the site picks the page; no rewrite rules are needed.
- One codebase, two sites. Without `VITE_SITE` the build is the public product site (`src/site/`). The GitHub Pages
  workflow builds with `VITE_SITE=internal`: the explainer and research tools (`src/InternalApp.tsx`) for the team.
  Each bundle contains only its own site, and the public site never links to the internal one. GitHub Pages is
  still reachable by anyone with its address; turn it off in the repository settings if it should not be.

## 2. Console through a Cloudflare Tunnel (owners only)

1. Zero Trust → Networks → Tunnels → Create a tunnel → Cloudflared, named `aineb-console`. On the "Install and run
   a connector" page, copy the command shown for any OS; the token is the long string starting `eyJ` at its end.
   Don't run that command anywhere: the VM runs cloudflared itself.
2. Public hostname (newer dashboards: "Published application routes"): subdomain `console`, domain
   `costorah.com`, service type `HTTP`, URL `localhost:8080`.
3. Put the token in Secret Manager from Cloud Shell (never in metadata, the repo or chat). `read -rs` keeps it off
   the screen and out of the shell history:
   ```sh
   read -rs CFT   # paste the eyJ… token, press Enter (nothing is shown)
   printf %s "$CFT" | gcloud secrets create aineb-cf-tunnel-token --data-file=- \
     --replication-policy=automatic --project=project-53ac2aea-6cc0-4a40-b7f
   unset CFT
   ```
4. On `aineb-gw`, cloudflared runs as the systemd unit `aineb-cloudflared` (installed from Cloudflare's signed apt
   repository, `tunnel run --token-file /etc/cloudflared/token`, root only, mode 0600). `aineb-gw` has no service
   account, so it can't read Secret Manager itself: the operator reads the secret, encrypts it to a one-time RSA-OAEP
   key the VM generated, and a job decrypts it there and deletes the key. The token never travels in clear.
   If the dashboard's "Continue" stays greyed out while creating the tunnel, leave the page: the tunnel is saved, and
   the route can be added under the tunnel's Configure → Public Hostname once the connector is up.
5. Update the console's sign-in settings for the new address:
   - Google Cloud console → the OAuth client → add the redirect URI `https://console.costorah.com/api/sso/callback`.
   - Metadata `aineb-console-oidc`: set `redirect_uri` to that same URL; keep `admin_users` to the owners' Gmail
     addresses only. A Google account that isn't listed is refused at sign-in.
   - Metadata `aineb-console-origins`: `https://console.costorah.com`.
   - Metadata `aineb-console-password-mode`: `off`, so the console can only be entered with Google.
   - Metadata `aineb-console-secure-cookie`: `1`, so the session cookie is only sent over https.
6. Recreate the console container so it reads the new settings (`gw-startup.sh` exports them on every boot).

### Optional second lock: Cloudflare Access

Zero Trust → Access → Applications → Self-hosted → `console.costorah.com`, policy "Allow" for the owners' e-mail
addresses. Cloudflare then checks the person before any request reaches the VM, and Google sign-in inside the
console still decides the role. Free for up to 50 users.

## Still to decide

- Whether to close the IAP / Cloud Shell route once the tunnel works.
