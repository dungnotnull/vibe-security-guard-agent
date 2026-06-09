FROM node:20-slim

RUN apt-get update && \
    apt-get install -y python3 python3-pip git --no-install-recommends && \
    pip3 install --no-cache-dir semgrep && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY dist/ ./dist/
COPY src/rules/ ./src/rules/
COPY src/prompts/ ./src/prompts/

RUN chmod +x /usr/local/bin/semgrep

ENV NODE_ENV=production
ENV ANTHROPIC_API_KEY=""

ENTRYPOINT ["node", "/app/dist/cli.js"]
CMD ["scan", "--help"]
