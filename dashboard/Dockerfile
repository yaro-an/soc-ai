FROM node:20-bookworm-slim AS build
WORKDIR /app
COPY dashboard/package.json ./
RUN npm install --no-audit --no-fund
COPY dashboard/ .
ARG VITE_API_URL=/api
ENV VITE_API_URL=$VITE_API_URL
RUN npm run build

FROM nginx:1.27-alpine
COPY dashboard/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
