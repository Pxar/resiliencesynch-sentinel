FROM node:20-alpine
WORKDIR /app
COPY package.json ./
COPY server.js ./
COPY lib/ ./lib/
COPY public/ ./public/
COPY .env.example ./
ENV PORT=8081
EXPOSE 8081
CMD ["node", "server.js"]