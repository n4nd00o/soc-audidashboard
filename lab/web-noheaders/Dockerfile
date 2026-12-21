# INTENTIONALLY INSECURE demo target (missing security headers, Server banner with version).
FROM nginx:1.27.5-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10
RUN rm -rf /etc/nginx/conf.d /docker-entrypoint.d
COPY nginx.conf /etc/nginx/nginx.conf
COPY index.html /usr/share/nginx/lab/index.html
USER nginx
EXPOSE 8080
ENTRYPOINT ["nginx", "-g", "daemon off;"]
