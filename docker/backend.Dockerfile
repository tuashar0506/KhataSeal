FROM ghcr.io/astral-sh/uv:0.13.15 AS uv
FROM python:3.13-slim
COPY --from=uv /uv /usr/local/bin/uv
RUN groupadd --gid 1000 khata && useradd --uid 1000 --gid 1000 --create-home khata \
    && mkdir /app /state /offline && chown khata:khata /app /state /offline
WORKDIR /app
COPY --chown=khata:khata pyproject.toml uv.lock ./
USER khata
RUN uv sync --frozen --no-dev
COPY --chown=khata:khata backend ./backend
COPY --chown=khata:khata verifier ./verifier
COPY --chown=khata:khata scripts ./scripts
ENV PATH="/app/.venv/bin:$PATH" PYTHONPATH="/app/backend" PYTHONDONTWRITEBYTECODE=1
EXPOSE 8000
CMD ["uvicorn", "khata.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
