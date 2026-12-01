# python:3.12-slim-trixie, pinned by digest (NFR-10)
FROM docker.io/library/python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
COPY requirements.txt /tmp/requirements.txt
RUN python -m venv --without-pip /opt/venv \
 && pip --python /opt/venv/bin/python install --no-cache-dir --no-deps \
      --require-hashes --only-binary :all: -r /tmp/requirements.txt

FROM docker.io/library/python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
# CVE-2026-124851: fixed package is newer than the base image. Drop once the base includes it.
RUN apt-get update \
 && apt-get install -y --only-upgrade --no-install-recommends libzstd1=1.5.7+dfsg-1+deb13u1 \
 && rm -rf /var/lib/apt/lists/*
# pip is not needed at run time
RUN pip uninstall -y --root-user-action=ignore pip
COPY --from=build /opt/venv /opt/venv
COPY shch_app /srv/shch_app
ARG APP_VERSION=dev
ARG APP_COMMIT=unknown
ENV APP_VERSION=$APP_VERSION \
    APP_COMMIT=$APP_COMMIT \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AC6_BREAK_HEALTH=1
WORKDIR /srv
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
  CMD ["/opt/venv/bin/python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"]
CMD ["/opt/venv/bin/python", "-m", "uvicorn", "shch_app.main:app", "--host", "0.0.0.0", "--port", "8080"]
