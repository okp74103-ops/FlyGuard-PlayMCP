FROM python:3.14-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 BIND_HOST=0.0.0.0 PORT=8000 FLYGUARD_DEMO_STATE=/state FLYGUARD_INVITATIONS_FILE=/app/invitations.json
WORKDIR /app
COPY playmcp_demo/requirements.lock /app/requirements.lock
RUN pip install --no-cache-dir -r /app/requirements.lock
COPY flyguard /app/flyguard
COPY playmcp_demo /app/playmcp_demo
COPY invitations.json /app/invitations.json
RUN useradd --uid 10001 --create-home demo && mkdir /state && chown demo /state
USER demo
EXPOSE 8000
CMD ["python", "-m", "playmcp_demo", "serve"]
