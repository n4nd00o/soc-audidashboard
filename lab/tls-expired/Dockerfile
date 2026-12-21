# INTENTIONALLY INSECURE demo target: nginx serving an EXPIRED self-signed certificate.
# The certificate (valid 2020-01-01..2020-01-02) is generated at build time.
FROM python:3.12.12-slim@sha256:f3fa41d74a768c2fce8016b98c191ae8c1bacd8f1152870a3f9f87d350920b7c AS certgen
RUN pip install --no-cache-dir cryptography==50.0.2
COPY gen_cert.py /gen_cert.py
RUN python /gen_cert.py /out

FROM nginx:1.27.5-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10
RUN rm -rf /etc/nginx/conf.d /docker-entrypoint.d
COPY nginx.conf /etc/nginx/nginx.conf
COPY --from=certgen --chown=nginx:nginx /out/ /etc/nginx/lab/
USER nginx
EXPOSE 8443
ENTRYPOINT ["nginx", "-g", "daemon off;"]
