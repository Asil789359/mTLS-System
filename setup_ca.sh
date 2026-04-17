#!/bin/bash

echo "🚀 STEP 1: Creating Certificate Authority (CA)"

# Generate CA private key
openssl genrsa -out ca.key 2048

# Generate CA certificate
openssl req -x509 -new -nodes -key ca.key -sha256 -days 365 \
  -subj "/CN=MyRootCA" \
  -out ca.crt

echo "✅ CA created successfully!"
echo "📁 Files generated: ca.key, ca.crt"
