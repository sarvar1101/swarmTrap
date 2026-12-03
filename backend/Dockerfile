FROM python:3.11-slim

WORKDIR /app

COPY backend /app/backend
RUN pip install --no-cache-dir /app/backend \
    && useradd --system --no-create-home --shell /usr/sbin/nologin appuser

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
