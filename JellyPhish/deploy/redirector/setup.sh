#!/usr/bin/env bash
#
# setup.sh — turn a fresh throwaway VM (Debian/Ubuntu) into a JellyPhish
# redirector: an nginx reverse proxy in front of your real, private phishing
# server. Optional — the JellyPhish app works with or without it.
#
# Usage:
#   sudo ./setup.sh --domain sso-verify.example.com --upstream 10.0.0.5:8080 --tls
#   sudo ./setup.sh --domain 203.0.113.9          --upstream 10.0.0.5:8080 --http-only
#
#   --domain      Public domain (or IP) of THIS redirector.
#   --upstream    host:port of your real JellyPhish phishing server (private).
#   --tls         Obtain a Let's Encrypt certificate and serve HTTPS (needs a
#                 real domain resolving to this VM, ports 80+443 open).
#   --http-only   Serve plain HTTP (quick testing / internal use; no cert).
#
set -euo pipefail

DOMAIN=""
UPSTREAM=""
MODE="tls"

while [ $# -gt 0 ]; do
    case "$1" in
        --domain)    DOMAIN="$2"; shift 2 ;;
        --upstream)  UPSTREAM="$2"; shift 2 ;;
        --tls)       MODE="tls"; shift ;;
        --http-only) MODE="http"; shift ;;
        *) echo "unknown arg: $1" >&2; exit 1 ;;
    esac
done

if [ -z "$DOMAIN" ] || [ -z "$UPSTREAM" ]; then
    echo "error: --domain and --upstream are required" >&2
    exit 1
fi
if [ "$(id -u)" != "0" ]; then
    echo "error: run as root (sudo)" >&2
    exit 1
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
export REDIRECTOR_DOMAIN="$DOMAIN"
export PHISH_UPSTREAM="$UPSTREAM"

echo "[*] Installing nginx..."
apt-get update -qq
apt-get install -y -qq nginx gettext-base
mkdir -p /var/www/html

write_http_only() {
    cat > /etc/nginx/sites-available/jellyphish-redirector <<EOF
upstream jellyphish_phish { server ${PHISH_UPSTREAM}; }
server {
    listen 80;
    server_name ${REDIRECTOR_DOMAIN};
    server_tokens off;
    location / {
        proxy_pass http://jellyphish_phish;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
}

write_bootstrap_http() {
    # Minimal HTTP server so certbot's webroot challenge can succeed before the
    # TLS config (which references certs that don't exist yet) is enabled.
    cat > /etc/nginx/sites-available/jellyphish-redirector <<EOF
server {
    listen 80;
    server_name ${REDIRECTOR_DOMAIN};
    server_tokens off;
    location /.well-known/acme-challenge/ { root /var/www/html; }
    location / { return 200 "ok"; }
}
EOF
}

enable_site() {
    ln -sf /etc/nginx/sites-available/jellyphish-redirector /etc/nginx/sites-enabled/jellyphish-redirector
    rm -f /etc/nginx/sites-enabled/default
    nginx -t
    systemctl reload nginx
}

if [ "$MODE" = "http" ]; then
    echo "[*] Writing HTTP-only reverse proxy..."
    write_http_only
    enable_site
    echo "[+] Redirector live (HTTP) at http://${DOMAIN}  ->  ${UPSTREAM}"
    exit 0
fi

echo "[*] Installing certbot..."
apt-get install -y -qq certbot

echo "[*] Bootstrapping HTTP for the ACME challenge..."
write_bootstrap_http
enable_site

echo "[*] Obtaining Let's Encrypt certificate for ${DOMAIN}..."
certbot certonly --webroot -w /var/www/html -d "${DOMAIN}" --non-interactive --agree-tos --register-unsafely-without-email

echo "[*] Rendering the TLS reverse proxy..."
envsubst '${REDIRECTOR_DOMAIN} ${PHISH_UPSTREAM}' \
    < "${HERE}/nginx-redirector.conf.template" \
    > /etc/nginx/sites-available/jellyphish-redirector
enable_site

echo "[+] Redirector live (HTTPS) at https://${DOMAIN}  ->  ${UPSTREAM}"
echo "[!] Reminder: firewall your JellyPhish phishing server so ${UPSTREAM} only"
echo "    accepts connections from THIS redirector (otherwise X-Forwarded-For can"
echo "    be spoofed to bypass network/country scope). See README.md."
