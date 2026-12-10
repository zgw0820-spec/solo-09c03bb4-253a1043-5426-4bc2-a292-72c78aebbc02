FROM python:3.11-slim-bookworm

# Stdlib-only application: no pip dependencies, so the image builds even when
# the build network only provides the base image.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    ARTREPO_DATA=/data/repo \
    ARTREPO_HOST=0.0.0.0 \
    ARTREPO_PORT=8080

WORKDIR /app

COPY artrepo /app/artrepo

RUN mkdir -p /data/repo

VOLUME ["/data/repo"]
EXPOSE 8080

HEALTHCHECK --interval=5s --timeout=3s --start-period=3s --retries=12 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"

# Entrypoint is the CLI; serve is the default subcommand behavior via cli.main
# when invoked as `python -m artrepo.cli serve`.
CMD ["python", "-m", "artrepo.cli", "serve"]
