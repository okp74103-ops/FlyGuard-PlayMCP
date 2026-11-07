FROM python:3.14-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 BIND_HOST=0.0.0.0 PORT=8080 FLYGUARD_DEMO_STATE=/state
WORKDIR /app
COPY playmcp_demo/requirements.lock /app/requirements.lock
RUN pip install --no-cache-dir -r /app/requirements.lock
COPY flyguard /app/flyguard
COPY playmcp_demo /app/playmcp_demo
RUN useradd --uid 10001 --create-home demo && mkdir /state && chown demo /state
USER demo
EXPOSE 8080
CMD ["python", "-m", "playmcp_demo", "serve"]
