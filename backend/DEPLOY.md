# Hosting the research service

The service is one container (`backend/Dockerfile`). It needs an HTTPS address and one secret.
Nothing here was built or run on a real host from the build environment: verify with the check at the end.

The Lovable app does not need this: it runs the engine in the visitor's browser (see `README.md`).
This is only for running the same research as a separate service.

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
