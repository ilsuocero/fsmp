FROM node:22-bookworm-slim

WORKDIR /app
COPY package*.json ./
RUN npm install --omit=dev
COPY src ./src

RUN mkdir -p /data && chown -R node:node /app /data
USER node

ENV PORT=7700
ENV HOST=0.0.0.0
ENV FSMP_DATA_DIR=/data
EXPOSE 7700

CMD ["node", "--no-warnings", "src/index.js"]
