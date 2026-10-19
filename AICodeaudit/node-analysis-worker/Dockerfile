FROM node:20-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY bin ./bin
COPY src ./src
COPY rules ./rules
EXPOSE 18089
HEALTHCHECK --interval=15s --timeout=3s --retries=5 CMD node -e "require('http').get('http://127.0.0.1:18089/healthz',{headers:{'x-worker-token':process.env.NODE_WORKER_TOKEN||''}},r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"
CMD ["node", "bin/node-analyze", "--serve", "--port", "18089"]
