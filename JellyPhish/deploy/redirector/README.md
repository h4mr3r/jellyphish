# JellyPhish redirector (optional)

A **redirector** is a small, disposable reverse proxy that sits in front of your real
JellyPhish phishing server. Targets and their security tools only ever touch the
redirector; if the link is investigated, blocked, or taken down, you burn a throwaway
VM instead of exposing the server that holds your campaign data and admin panel.

**This is optional and requires no changes to JellyPhish.** The app already supports it:
it honors `X-Forwarded-For`, so click tracking, network scope (`netscope`) and country
scope (`geoscope`) keep working through the proxy, and the admin/phish servers are
already separate.

```
  target ──▶ redirector VM (public, throwaway) ──proxy──▶ JellyPhish phish server (private)
             sso-verify.example.com                       10.0.0.5:8080  (firewalled)
```

## Use it

On a fresh Debian/Ubuntu VM (with your redirector domain pointing at it):

```sh
# HTTPS with a free Let's Encrypt cert (real domain, ports 80+443 open):
sudo ./setup.sh --domain sso-verify.example.com --upstream 10.0.0.5:8080 --tls

# or plain HTTP for quick/internal testing:
sudo ./setup.sh --domain 203.0.113.9 --upstream 10.0.0.5:8080 --http-only
```

Then in JellyPhish, set the campaign **URL** to the redirector
(`https://sso-verify.example.com`) so email links and the tracking pixel point at it.

## Files

- `nginx-redirector.conf.template` — the nginx reverse-proxy config (TLS). `setup.sh`
  fills in the domain/upstream with `envsubst`.
- `setup.sh` — installs nginx (+ certbot for `--tls`), obtains the cert, and enables the
  proxy. Validate on the VM with `nginx -t`.

## Security notes

- **Firewall the phishing server.** Bind JellyPhish's phishing listener to a private
  interface and allow inbound only from the redirector's IP. Because `X-Forwarded-For` is
  trusted, a phishing server reachable directly from the internet could have that header
  spoofed to bypass network/country scope. The redirector is the only thing that should
  talk to it.
- **Keep the admin panel off the redirector.** This proxy forwards only the phishing
  server (`:8080`), never the admin server (`:3333`). Reach admin over VPN/SSH, not the
  redirector.
- **Disposable by design.** Use a fresh redirector VM + domain per engagement and tear it
  down afterwards. The `--tls` cert auto-renews via certbot while the box lives.
- Optional edge pre-filter: the template has a commented `if` block to drop obvious
  scanner User-Agents at the redirector too, in front of the app's own scanner filter.
