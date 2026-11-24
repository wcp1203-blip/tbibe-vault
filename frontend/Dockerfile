# syntax=docker/dockerfile:1
# Build from this directory:
#   docker build -t tbibe-vault-frontend frontend

FROM nginxinc/nginx-unprivileged:1.30-alpine

# The base image is rebuilt only every few weeks, and the image scan (#61)
# fails on any fix released in between. Take the fixes now: Alpine's for the
# system packages, nginx.org's for nginx and its modules (the repository the
# base image installs nginx from, signed with the key it leaves in
# /etc/apk/keys). Then back to the unprivileged user the Pod runs as.
USER root
RUN apk upgrade --no-cache \
        --repository "https://nginx.org/packages/alpine/v$(cut -d. -f1,2 /etc/alpine-release)/main" \
    && nginx -v
USER 101

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY index.html app.js style.css /usr/share/nginx/html/
EXPOSE 8080
HEALTHCHECK --interval=5s --timeout=3s --retries=5 \
    CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]
