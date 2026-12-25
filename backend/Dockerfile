# SIL Explorer research service: the unmodified NGBSE engine at a pinned commit plus the integration layer.
FROM python:3.12-slim
ARG NGBSE_COMMIT=70fb902a0ef81bb3531be6571cf0df461c6e5ac0
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && git clone https://github.com/E-AI-MODEL/NGBSE20.3 /opt/ngbse \
    && git -C /opt/ngbse checkout --detach "$NGBSE_COMMIT" \
    && test "$(git -C /opt/ngbse rev-parse HEAD)" = "$NGBSE_COMMIT" \
    && useradd --create-home --uid 10001 sil
COPY sil_explorer /app/sil_explorer
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 755 /usr/local/bin/docker-entrypoint.sh
WORKDIR /app
ENV NGBSE_ROOT=/opt/ngbse \
    HOME=/home/sil \
    SIL_EXPLORER_DATA=/home/sil/data \
    SIL_EXPLORER_HOST=0.0.0.0 \
    PORT=8787 \
    PYTHONUNBUFFERED=1
# Required at run time: SIL_EXPLORER_TOKEN (32-128 characters). Optional: GITHUB_TOKEN (read-only, no scopes).
# The entrypoint gives the data directory (possibly a mounted volume) to the unprivileged user and drops root.
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8787')+'/healthz',timeout=4)"
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["python", "-m", "sil_explorer", "serve"]
