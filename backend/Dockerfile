# SIL Explorer research service: the unmodified NGBSE engine at a pinned commit plus the integration layer.
FROM python:3.12-slim
ARG NGBSE_COMMIT=abe9474f46ad8dbd976ba674055d6fdd9c93deb5
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && git clone https://github.com/E-AI-MODEL/NGBSE20.3 /opt/ngbse \
    && git -C /opt/ngbse checkout --detach "$NGBSE_COMMIT" \
    && test "$(git -C /opt/ngbse rev-parse HEAD)" = "$NGBSE_COMMIT" \
    && useradd --create-home --uid 10001 sil
COPY sil_explorer /app/sil_explorer
USER sil
WORKDIR /app
ENV NGBSE_ROOT=/opt/ngbse \
    SIL_EXPLORER_DATA=/home/sil/data \
    SIL_EXPLORER_HOST=0.0.0.0 \
    PORT=8787 \
    PYTHONUNBUFFERED=1
# Required at run time: SIL_EXPLORER_TOKEN (32-128 characters). Optional: GITHUB_TOKEN (read-only, no scopes).
EXPOSE 8787
CMD ["python", "-m", "sil_explorer", "serve"]
