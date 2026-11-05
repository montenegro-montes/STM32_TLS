ARG BASE_IMAGE=mt-tls-mtc:local
FROM ${BASE_IMAGE}

ARG BASE_IMAGE
ARG SOURCE_COMMIT=unknown
ARG SOURCE_STATE=unknown

LABEL org.opencontainers.image.title="STM32 TLS laboratory" \
      org.opencontainers.image.revision="${SOURCE_COMMIT}" \
      laboratory.source-state="${SOURCE_STATE}" \
      laboratory.base-image="${BASE_IMAGE}"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LAB_SOURCE_COMMIT=${SOURCE_COMMIT} \
    LAB_SOURCE_STATE=${SOURCE_STATE} \
    LAB_BASE_IMAGE=${BASE_IMAGE}

WORKDIR /opt/stm32-lab

# The A1/reconnection/A2 server pair requires the current MT s_server patch.
# Reject a stale MT base image before a board campaign can start.
RUN /opt/mtc/openssl.sh s_server -help 2>&1 | grep -q -- '-mtc_standalone_trust' && \
    /opt/mtc/openssl.sh s_server -help 2>&1 | grep -q -- '-mtc_landmark_cert'

COPY host/tls_verification_server.py /opt/stm32-lab/host/tls_verification_server.py
COPY host/application_payload.py /opt/stm32-lab/host/application_payload.py
COPY host/application_payload.py /opt/stm32-lab/docker/application_payload.py
COPY docker/entrypoint.py /opt/stm32-lab/docker/entrypoint.py
COPY host/signature_profiles.py /opt/stm32-lab/docker/signature_profiles.py
COPY host/build_signature_fixtures.py host/signature_profiles.py host/signature_openssl.py /opt/stm32-lab/host/
COPY host/build_x509_depths.py /opt/stm32-lab/host/build_x509_depths.py
COPY host/verify_x509_depths.py /opt/stm32-lab/host/verify_x509_depths.py
COPY docker/credential_tool.py /opt/stm32-lab/docker/credential_tool.py

EXPOSE 4443

ENTRYPOINT ["python3", "/opt/stm32-lab/docker/entrypoint.py"]
