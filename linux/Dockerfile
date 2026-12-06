# ai-decoy-hunter — containerized scanner image
# Build from the repository root:  docker build -f linux/Dockerfile -t ai-decoy-hunter .
# Scan a mounted directory:        docker run --rm -v "$PWD:/scan" ai-decoy-hunter --surface all /scan
FROM python:3.12-slim

WORKDIR /app
COPY python/ /app/python/
RUN pip install --no-cache-dir /app/python

WORKDIR /scan
ENTRYPOINT ["decoy-hunter"]
CMD ["--help"]
