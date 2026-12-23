FROM python:3.13-slim
COPY pyproject.toml README.md LICENSE /src/
COPY src /src/src
RUN pip install --no-cache-dir /src && rm -rf /src && useradd --system --uid 10001 hares
USER 10001
WORKDIR /work
ENTRYPOINT ["hares"]
