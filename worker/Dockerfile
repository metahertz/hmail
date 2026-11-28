# Build from the repository root:  docker build -f worker/Dockerfile .
# The worker is standard-library Python and shares the JMAP client with the CLI.
FROM python:3.13-alpine

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY cli/__init__.py cli/stalwart.py cli/
COPY worker/__init__.py worker/__main__.py worker/snooze.py worker/

USER nobody
CMD ["python", "-m", "worker"]
