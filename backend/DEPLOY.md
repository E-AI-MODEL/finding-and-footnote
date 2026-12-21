# Hosting the research service

The service is one container (`backend/Dockerfile`). It needs an HTTPS address and one secret.
Nothing here was built or run on a real host from the build environment: verify with the check at the end.

## Render (blueprint in `render.yaml`)

1. Connect this Lovable project to GitHub (Lovable: GitHub button → connect), so Render can read the code.
2. In Render: New → Blueprint → pick the repository. Render reads `render.yaml`.
3. Render asks for `SIL_EXPLORER_TOKEN`: paste the key generated in Lovable's secret form
   (32-128 characters; letters, digits, `-`, `_`). `GITHUB_TOKEN` is optional (read-only, no scopes).
4. Wait for the first deploy, then copy the service address (`https://….onrender.com`).
5. In Lovable, set the secrets `SIL_BACKEND_URL` (that address) and `SIL_BACKEND_TOKEN` (the same key).

The blueprint uses the free plan. That means: the service sleeps when idle (the first search after a pause
can fail or take about a minute) and stored results disappear on every restart. For results that stay the
full 72 hours, choose a paid plan in Render and add a disk mounted at `/home/sil/data`.

## Any other Docker host (Fly.io, own server)

```sh
docker build -t sil-explorer backend/
docker run -d --restart unless-stopped -p 8787:8787 -v sil-data:/home/sil/data \
  -e SIL_EXPLORER_TOKEN=<key> -e GITHUB_TOKEN=<optional> sil-explorer
```

Put HTTPS in front (the host's proxy, Caddy or nginx). The container listens on `$PORT` (default 8787),
answers the liveness probe at `/healthz` without a key, and drops root after preparing the data directory.

## Check

```sh
curl -s https://<address>/healthz                                       # {"ok": true}
curl -s -H "Authorization: Bearer <key>" https://<address>/v1/health    # pinned commit, live_research true
```
