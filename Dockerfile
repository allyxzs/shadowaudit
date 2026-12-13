FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOST=0.0.0.0 PORT=8787
WORKDIR /app
COPY pyproject.toml requirements.txt README.md LICENSE ./
COPY shadowaudit ./shadowaudit
RUN pip install --no-cache-dir . && useradd --create-home --uid 10001 shadowaudit && mkdir -p /data && chown -R shadowaudit:shadowaudit /data
USER shadowaudit
ENV SHADOWAUDIT_DB=/data/shadowaudit.sqlite3
EXPOSE 8787
CMD ["shadowaudit", "serve", "--host", "0.0.0.0", "--port", "8787"]
