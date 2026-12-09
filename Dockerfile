FROM python:3.12-slim

RUN useradd --create-home --uid 10001 sluis
WORKDIR /app
ENV SLUIS_HOME=/app
COPY pyproject.toml README.md ./
COPY sluis ./sluis
COPY playbooks ./playbooks
COPY demo ./demo
RUN pip install --no-cache-dir .

USER sluis
EXPOSE 8080
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')"
CMD ["uvicorn", "sluis.api:app", "--host", "0.0.0.0", "--port", "8080"]
