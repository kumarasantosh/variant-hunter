# Trusted base image. Target code is never present here, so this build may use the network.
FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
COPY base-requirements.txt /tmp/base-requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/base-requirements.txt \
    && rm /tmp/base-requirements.txt \
    && groupadd --gid 10001 sandbox \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin sandbox \
    && mkdir -p /opt/target/pkg /opt/target/deps \
    && chown -R 10001:10001 /opt/target
# Owned by root, so the unprivileged target cannot change the code that judges it.
COPY install.py runner.py /opt/vh/
USER 10001:10001
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1
