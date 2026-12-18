# Build from the repository root:  docker build -f worker/Dockerfile .
# The worker is standard-library Python and shares code with the CLI. The same
# image runs the metrics exporter (`python -m worker.exporter`).
FROM python:3.13-alpine

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY cli/*.py cli/
COPY worker/*.py worker/

USER nobody
CMD ["python", "-m", "worker"]
