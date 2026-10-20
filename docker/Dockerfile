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

COPY host/tls_verification_server.py /opt/stm32-lab/host/tls_verification_server.py
COPY docker/entrypoint.py /opt/stm32-lab/docker/entrypoint.py

EXPOSE 4443

ENTRYPOINT ["python3", "/opt/stm32-lab/docker/entrypoint.py"]
