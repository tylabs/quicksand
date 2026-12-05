# Debian 13 (Trixie) ships OpenSSL 3.5+ with native FIPS 203 ML-KEM (X25519MLKEM768)
# so boto3 negotiates hybrid post-quantum TLS with Amazon S3 endpoints.
FROM python:3.13-slim-trixie

LABEL maintainer=https://github.com/tylabs
WORKDIR /app

# Create non-root runtime user and install build tools only if needed for native wheels
RUN groupadd -g 10001 appuser && \
    useradd -u 10001 -g 10001 -M -s /sbin/nologin appuser

# Install pinned dependencies and AWS Lambda Runtime Interface Client into /app
RUN python3 -m pip install --no-cache-dir \
    "quicksand>=2.3.4,<3.0.0" \
    "boto3>=1.35.0,<2.0.0" \
    "awslambdaric>=2.2.0,<4.0.0" \
    -t /app

# Copy Lambda function code as root-owned, world-readable
COPY --chown=0:0 functions/*.py /app/
RUN chmod -R a+rX /app

ENV HOME=/tmp \
    PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10001:10001

# Set the AWS Lambda Runtime Interface Client entrypoint and handler
ENTRYPOINT ["python3", "-m", "awslambdaric"]
CMD ["lambda_function.lambda_handler"]
