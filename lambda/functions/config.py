import os
import boto3
import botocore.config

# General Settings Here


# S3 bucket - don't need the secret if you have given lambda permissions for s3
# Explicitly enforce SigV4 (HMAC-SHA256) and modern virtual-hosted-style endpoints
boto_s3 = boto3.client(
    's3',
    region_name='##region###',
    config=botocore.config.Config(signature_version='s3v4'),
)

qs_bucket = '##bucketname###'

qs_url = 'https://scan.tylabs.com/report?uuid='

# Optional AWS KMS Key ID/ARN for SSE-KMS encryption of cached reports (defaults to AES-256)
qs_kms_key = os.environ.get('QS_KMS_KEY')
