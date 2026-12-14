# Security-plane image: IdP, PEP, NEP (gate) and control plane share one image
# and differ by their command. Standard library only: no dependency to install.
FROM python:3.12-slim@sha256:02108f5d322dd89f1c9e552442c25acb0543dfdbc455693a5599624f20d9155d
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY config ./config
COPY security ./security
COPY policies ./policies
# A non-root user: the services need no privilege.
RUN useradd -r -u 10001 ztdt && mkdir -p /data && chown ztdt /data
USER ztdt
