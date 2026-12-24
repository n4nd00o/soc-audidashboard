# INTENTIONALLY INSECURE demo target: nginx serving an EXPIRED self-signed certificate.
# The certificate (valid 2020-01-01..2020-01-02) is generated at build time.
FROM python:3.12.16-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS certgen
COPY requirements.txt /requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /requirements.txt
COPY gen_cert.py /gen_cert.py
RUN python /gen_cert.py /out

FROM nginx:1.31.0-alpine@sha256:2f07d83bf561b506400dc183b1b2003803e39efbd22451f848adaba14d28c7c7
RUN rm -rf /etc/nginx/conf.d /docker-entrypoint.d
COPY nginx.conf /etc/nginx/nginx.conf
COPY --from=certgen --chown=nginx:nginx /out/ /etc/nginx/lab/
USER nginx
EXPOSE 8443
ENTRYPOINT ["nginx", "-g", "daemon off;"]
