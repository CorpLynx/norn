# Build context: the repository root.   docker build -f deploy/Dockerfile -t norn-central:<tag> .
# Pin by tag plus digest. Replace the placeholder digests with the real ones before a release build.
# python:3.12-slim @sha256:<digest>
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md THIRD_PARTY.md ./
COPY src ./src
RUN python -m venv /opt/norn \
 && /opt/norn/bin/pip install --no-cache-dir ".[central]"

# python:3.12-slim @sha256:<digest>
FROM python:3.12-slim
# No compilers, no pip cache: only the finished virtualenv is copied in.
COPY --from=build /opt/norn /opt/norn
ENV PATH=/opt/norn/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
WORKDIR /tmp
ENTRYPOINT ["norn-central"]
CMD ["serve", "-c", "/etc/norn-central/central.yaml"]
