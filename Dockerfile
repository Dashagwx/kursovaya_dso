# Application image.
# NOTE (coursework): this is the VULNERABLE version used in the first
# pipeline run. Problems Trivy / Checkov are expected to report:
#   I4  old Debian base (bullseye) with known OS CVEs, tag not pinned by digest
#   I5  container runs as root, no HEALTHCHECK, ADD instead of COPY,
#       pip cache kept in the image
FROM python:3.11-slim-bullseye

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
        postgresql-client curl \
    && rm -rf /var/lib/apt/lists/*

ADD requirements.txt .
RUN pip install -r requirements.txt

ADD . .

EXPOSE 8000

CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "3", "--preload", "--access-logfile", "-", "wsgi:app"]
