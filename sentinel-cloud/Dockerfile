FROM node:20-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY . ./
RUN mkdir -p /app/data
EXPOSE 8082
ENV PORT=8082
ENV NODE_ENV=production
CMD ["node", "server.js"]

