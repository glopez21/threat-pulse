# Traefik & Cloudflare SSL Setup

## Overview

Configure Traefik to automatically obtain SSL certificates using Let's Encrypt with Cloudflare DNS challenge.

## Prerequisites

- Cloudflare account with a domain (e.g., `4rk3.io`)
- Cloudflare API token with "Edit zone DNS" permission

## Step 1: Get Cloudflare API Token

1. Go to [Cloudflare Dashboard](https://dash.cloudflare.com/profile/api-tokens)
2. Click "Create Custom Token"
3. Configure permissions:
   - Zone - DNS - Edit
4. Copy the generated token

## Step 2: Update Environment Variables

Edit `.env` file:

```bash
CF_API_EMAIL=your_email@domain.com
CLOUDFLARE_API_TOKEN=your_cloudflare_token_here
```

## Step 3: Create DNS Record

In Cloudflare dashboard:

| Type | Name | Value | Proxy |
|------|------|-------|-------|
| A | dev | YOUR_SERVER_IP | DNS only |

**Important:** Set proxy to "DNS only" (not proxied) - required for ACME DNS challenge to work.

## Step 4: Restart Traefik

```bash
cd /home/w01f/projects/threat-pulse
docker-compose restart traefik
```

## Step 5: Verify SSL

Check Traefik logs:
```bash
docker-compose logs -f traefik
```

Look for: `The certificate has been successfully obtained`

## Adding More Subdomains

To add more services (e.g., `grafana.4rk3.io`), add labels to the service in docker-compose.yml:

```yaml
labels:
  - "traefik.http.routers.grafana-secure.rule=Host(`grafana.4rk3.io`)"
  - "traefik.http.routers.grafana-secure.tls=true"
  - "traefik.http.routers.grafana-secure.tls.certresolver=letsencrypt"
  - "traefik.http.routers.grafana-secure.entrypoints=websecure"
```

Then create A records in Cloudflare for each subdomain.

## Troubleshooting

### Certificate not issuing
- Check Cloudflare API token has correct permissions
- Verify DNS record exists and is not proxied
- Check Traefik logs: `docker-compose logs traefik`

### DNS challenge timeout
- Ensure DNS propagation (wait a few minutes)
- Check that the _acme-challenge TXT record appears in DNS

### Mixed Content warnings (HTTP resources)
- Update frontend API calls to use relative paths
- Ensure all resources load over HTTPS

## Current Configuration

- **Domain:** dev.4rk3.io
- **HTTPS Router:** Enabled with auto SSL
- **HTTP → HTTPS:** Enabled
- **Certificate Resolver:** letsencrypt (Cloudflare DNS challenge)