# syntax=docker/dockerfile:1.7
# Pin by digest in CI (scripts/pin-digests.sh); tags alone can be re-pointed.
ARG PYTHON_IMAGE=python:3.12-slim-bookworm

# ---- stage 1: build the virtualenv (pip never ships in the runtime layer path used) ----
FROM ${PYTHON_IMAGE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY requirements.txt .
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes --no-deps -r requirements.txt

# ---- stage 2: runtime ----
FROM ${PYTHON_IMAGE}
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 DATA_DIR=/data
RUN groupadd -r -g 10001 app \
 && useradd -r -u 10001 -g app -M -s /usr/sbin/nologin app \
 && mkdir /data && chown 10001:10001 /data && chmod 700 /data \
 && (find / -xdev -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null || true)
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY --chown=root:root --chmod=0444 app.py .
USER 10001:10001
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=4s --start-period=15s --retries=3 \
  CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/login', timeout=3)"]
CMD ["gunicorn", "-b", "0.0.0.0:8000", "--preload", "--workers", "2", "--timeout", "30", \
     "--worker-tmp-dir", "/dev/shm", "--limit-request-line", "4094", "app:app"]
