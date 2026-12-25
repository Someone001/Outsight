FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml alembic.ini ./
COPY src ./src

RUN pip install --no-cache-dir . && mkdir -p /app/data

ENV SURFACESHIFT_ENV=production
ENV SURFACESHIFT_HOST=0.0.0.0
ENV SURFACESHIFT_PORT=8000
ENV SURFACESHIFT_DATABASE_URL=sqlite:////app/data/surfaceshift.db
ENV SURFACESHIFT_CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173

EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && uvicorn surfaceshift.api.app:app --host 0.0.0.0 --port 8000"]
