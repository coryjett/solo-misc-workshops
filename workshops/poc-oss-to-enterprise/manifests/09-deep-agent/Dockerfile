# Part 09: Deep Agents on kagent BYO. Based on python/samples/langgraph/currency/Dockerfile.
# Build from the root of the kagent Python workspace (the folder with packages/ and uv.lock),
# after copying this folder to samples/langgraph/deep-research and running `uv lock`.
#
# Keep the bookworm base and the uv-managed Python: the sample notes that Agent Substrate's gVisor
# checkpoint/restore crashes processes linked against newer glibc (trixie) and the system CPython.
FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim

WORKDIR /app

RUN apt-get update && apt-get install -y build-essential \
    && rm -rf /var/lib/apt/lists/* && apt-get clean

ENV UV_PYTHON_PREFERENCE=only-managed
ENV UV_PYTHON_INSTALL_DIR=/python

COPY samples samples
COPY packages packages
COPY pyproject.toml pyproject.toml
COPY README.md README.md
COPY .python-version .python-version
COPY uv.lock uv.lock

RUN uv sync --locked --no-dev --package deep-research \
    && uv cache clean

ENV PYTHONPATH=/app
# Compile bytecode at build time so each wake does not pay for it.
RUN /app/.venv/bin/python -m compileall -q /app/samples /app/packages /app/.venv/lib || true

EXPOSE 80 8081

# The Harness sets workload.command; this CMD is for local runs only.
CMD ["/app/.venv/bin/python", "samples/langgraph/deep-research/deep_research/cli.py"]
