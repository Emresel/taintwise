FROM node:latest
ENV API_TOKEN=abc123def456
RUN curl -fsSL https://example.com/install.sh | bash
COPY .env /app/.env
USER root
