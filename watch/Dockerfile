# The watcher of OWNERSHIP.md as a small container. Build from the top folder:
#   docker build -f watch/Dockerfile -t tile-watch .
FROM python:3.13-slim
WORKDIR /app
COPY requirements-owner.txt ./
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements-owner.txt
COPY owner.py verify.py ./
RUN useradd --uid 10001 --no-create-home watch && mkdir /state && chown watch /state
USER watch
VOLUME /state
# The state file is written after every round, so an old one means that the watcher hangs.
HEALTHCHECK --interval=5m --timeout=10s --start-period=30m CMD ["python", "-c", \
  "import os, time, sys; sys.exit(time.time() - os.path.getmtime('/state/tiles.json') > 3600)"]
ENTRYPOINT ["python", "-u", "owner.py", "watch", "/state/tiles.json"]
