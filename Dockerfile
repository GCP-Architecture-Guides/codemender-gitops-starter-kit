# Copyright 2023 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# you may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# This code is for PoC environment only.
# This demo code is not built for production workload.

# Production runtime container. The web dashboard UI is not part of this release: the services
# serve the API only (main.py mounts a UI only when frontend/out exists).
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1
WORKDIR /app


# Install system dependencies (polyglot compilers, build essentials, and networking utilities)
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    unzip \
    ripgrep \
    fd-find \
    zstd \
    procps \
    build-essential \
    gcc \
    g++ \
    make \
    golang-go \
    netcat-openbsd \
    sqlite3 \
    default-jdk \
    maven \
    && ln -sf /usr/bin/fdfind /usr/local/bin/fd \
    && curl -fsSL https://deb.nodesource.com/setup_24.x | bash - \
    && apt-get install -y nodejs \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory "*" \
    && npm install -g express axios body-parser sqlite3

# Unprivileged runtime user. The app and every cm subprocess it starts run as this
# user, so the agent can't install packages (apt) or modify the image's code and tools, all of
# which stay root-owned. Writable locations: $HOME (~/.codemender), /tmp (workspaces) and the
# Go paths below. HOME is set at the end, after the root build steps.
RUN useradd --create-home --uid 10001 --shell /bin/bash codemender

ENV NODE_PATH=/usr/local/lib/node_modules
ENV GOPATH=/opt/go
ENV GOCACHE=/opt/go-cache
ENV GO111MODULE=auto
ENV CGO_ENABLED=1

# Pre-populate and compile github.com/mattn/go-sqlite3 in GOPATH so single-file Go samples
# (`vulnerable_app.go` with no go.mod) build and run offline inside `cm verify`. GOPATH and the
# warm build cache belong to the runtime user, which needs a writable Go cache.
RUN git clone --depth 1 --branch v1.14.22 https://github.com/mattn/go-sqlite3.git /opt/go/src/github.com/mattn/go-sqlite3 \
    && rm -rf /opt/go/src/github.com/mattn/go-sqlite3/.git \
    && go install github.com/mattn/go-sqlite3 \
    && printf 'package main\nimport (\n\t"database/sql"\n\t_ "github.com/mattn/go-sqlite3"\n)\nfunc main() { _, _ = sql.Open("sqlite3", ":memory:") }\n' > /tmp/go_sqlite_smoke.go \
    && go build -o /tmp/go_sqlite_smoke /tmp/go_sqlite_smoke.go \
    && /tmp/go_sqlite_smoke \
    && rm -f /tmp/go_sqlite_smoke /tmp/go_sqlite_smoke.go \
    && chown -R codemender:codemender /opt/go /opt/go-cache


# Install python dependencies (constraints pin the exact versions of the currently deployed image)
COPY backend/requirements.txt backend/constraints.txt ./
RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt

# Copy backend files
COPY backend/ ./


# Install the CodeMender CLI inside the container path.
# Pinned (not the moving `stable` channel) so every build is reproducible. 0.26.0 includes
# native monorepo improvements (--plain, --duration, --enable-bash, --skip-toolchain-check,
# --no-reset, stall detection, and exit-50 budget signalling). Bump deliberately when changing.
# The download is verified against CM_CLI_SHA256 (sha256 of the 0.26.0 linux-amd64 zip);
# update both values together when bumping the version.
ARG CM_CLI_VERSION=0.26.0
ARG CM_CLI_SHA256=3b43b2f74e3f5949379904e59acada53a3fdb6c7de8720bb97c65a7a966d79ff
RUN curl -fsSL -o cm-linux-amd64.zip "https://artifactregistry.googleapis.com/download/v1/projects/cmoc-prod/locations/us/repositories/codemender-cli-production/files/cm%3A${CM_CLI_VERSION}%3Acm-linux-amd64.zip:download?alt=media" \
    && echo "${CM_CLI_SHA256}  cm-linux-amd64.zip" | sha256sum -c - \
    && unzip cm-linux-amd64.zip \
    && chmod +x cm \
    && mv cm /usr/local/bin/cm \
    && rm cm-linux-amd64.zip \
    && cm --version

# The image leaves the cm OS-level sandbox on by default; deploy.sh sets CM_DISABLE_SANDBOX=true
# on ephemeral Cloud Run services (overridable via --keep-cm-sandbox or CM_DISABLE_SANDBOX=false),
# and backend/cm_tools.py forwards the variable via its allowlist.

# Bound per-JVM Maven heap so concurrent parallel /verify worktrees stay within container RAM.
ENV MAVEN_OPTS="-Xmx2g -XX:+UseG1GC"
RUN mkdir -p /home/codemender/.m2

# 9080, not 8080: cm verification starts sample apps on common ports such as Spring's 8080.
EXPOSE 9080
ENV HOME=/home/codemender
RUN chown -R codemender:codemender /home/codemender
USER codemender
CMD python3 -m uvicorn main:app --host 0.0.0.0 --port ${PORT:-9080}
