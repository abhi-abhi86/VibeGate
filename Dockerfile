FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates git && \
    curl -sSfL https://github.com/gitleaks/gitleaks/releases/download/v8.21.2/gitleaks_8.21.2_linux_x64.tar.gz \
      | tar -xz -C /usr/local/bin gitleaks && \
    curl -sSfL https://github.com/google/osv-scanner/releases/download/v1.9.2/osv-scanner_linux_amd64 \
      -o /usr/local/bin/osv-scanner && \
    chmod +x /usr/local/bin/osv-scanner && \
    rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md ./
COPY vibegate ./vibegate

RUN pip install --no-cache-dir semgrep && \
    pip install --no-cache-dir -e .

ENTRYPOINT ["vibegate"]
CMD ["--help"]

