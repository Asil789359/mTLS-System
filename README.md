# mTLS System Architecture

A complete implementation of mutual TLS (mTLS) authentication between microservices using Python, Flask, and the cryptography library.

## 🏗️ Architecture Overview

```
Service A ⇄ Service B
   ↑             ↑
Client Cert   Server Cert
   ↓             ↓
     Trusted by same CA
```

This implementation demonstrates:
- **Certificate Authority (CA)**: Root of trust
- **Service A**: Client with mTLS authentication
- **Service B**: Server requiring client certificate verification
- **Zero Trust**: Both services verify each other's identity

## 🚀 Quick Start

### Prerequisites

- Python 3.7+
- pip (Python package manager)

### Setup

1. **Clone or download this project**
2. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Generate certificates**:
   ```bash
   python cert_generator.py
   ```
   This creates:
   - `ca.key`, `ca.crt` (Certificate Authority)
   - `serviceA.key`, `serviceA.crt` (Client certificate)
   - `serviceB.key`, `serviceB.crt` (Server certificate)

4. **Test the implementation**:
   ```bash
   python test_mtls.py
   ```

## 🧪 Manual Testing

### Step 1: Start the Server

```bash
python server.py
```

Expected output:
```
🚀 Starting Service B (mTLS server)
📍 Server will run on https://localhost:5000
🔒 mTLS is enabled - client certificate required
* Running on https://0.0.0.0:5000
```

### Step 2: Run the Client

In a new terminal:

```bash
python client.py
```

Expected output:
```
🚀 mTLS Client (Service A)
==================================================
✅ Client certificates configured successfully
🔗 Making GET request to: https://localhost:5000/
📥 Response status: 200
📄 Response: {'message': 'Hello from Service B (mTLS secured)', 'client': {...}, 'status': 'success'}

🧪 Testing basic connection...
✅ Status: 200
📄 Response: {...}

🏥 Testing health check...
✅ Status: 200
📄 Response: {...}

🔐 Testing secure endpoint...
✅ Status: 200
📄 Response: {...}

❌ Testing without client certificate (should fail)...
✅ Expected SSL Error (mTLS working): ...

📊 Test Results: 4/4 passed
🎉 All tests passed! mTLS is working correctly.
```

## 📁 Project Structure

```
mTLS System Architecture/
├── cert_generator.py    # Certificate generation script
├── server.py           # mTLS server (Service B)
├── client.py           # mTLS client (Service A)
├── test_mtls.py        # Comprehensive test suite
├── requirements.txt     # Python dependencies
├── README.md          # This file
├── ca.key             # CA private key
├── ca.crt             # CA certificate
├── serviceA.key       # Service A private key
├── serviceA.crt       # Service A certificate
├── serviceB.key       # Service B private key
└── serviceB.crt       # Service B certificate
```

## 🔧 Configuration

### Server Endpoints

- `GET /` - Basic endpoint with client info
- `GET /health` - Health check endpoint
- `GET /secure-data` - Secure endpoint requiring valid client certificate

### Certificate Details

- **CA**: Root certificate authority (365 days validity)
- **Service A**: Client certificate for mTLS authentication
- **Service B**: Server certificate with client certificate verification

All certificates include:
- Subject Alternative Names (SAN) for localhost
- 2048-bit RSA keys
- SHA-256 signatures
- 365-day validity period

## 🛡️ Security Features

### ✅ Implemented

- **Mutual Authentication**: Both client and server verify each other
- **Certificate Validation**: Proper certificate chain verification
- **Encryption**: TLS 1.2+ encryption for all communications
- **Client Certificate Enforcement**: Server rejects connections without valid client certs
- **Certificate Information Extraction**: Server can access client certificate details

### 🔒 Security Considerations

- Private keys are stored unencrypted (for demo purposes)
- No certificate rotation mechanism
- No revocation checking (CRL/OCSP)
- Self-signed certificates (production should use proper CA)

## 🚀 Production Upgrade Path

### 1. SPIFFE-style Identities

Replace simple CN with SPIFFE IDs:
```
CN=serviceA → spiffe://company.com/serviceA
CN=serviceB → spiffe://company.com/serviceB
```

### 2. Automated Certificate Management

- **SPIRE**: Automatic identity and certificate distribution
- **Cert-Manager**: Kubernetes certificate automation
- **Certificate Rotation**: Every few hours for security

### 3. Service Mesh Integration

- **Istio**: Automatic mTLS with sidecar proxies
- **Linkerd**: Simpler alternative with automatic mTLS
- **Envoy**: Sidecar pattern for TLS termination

### 4. Kubernetes Deployment

```yaml
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
spec:
  mtls:
    mode: STRICT
```

## 🧪 Testing

### Automated Tests

Run the comprehensive test suite:

```bash
python test_mtls.py
```

This tests:
- ✅ Valid mTLS connections
- ✅ Invalid client certificate rejection
- ✅ Certificate validation
- ✅ Server certificate verification

### Manual Testing Scenarios

1. **Valid Connection**: Both certificates present
2. **Missing Client Cert**: Should fail with SSL error
3. **Invalid Client Cert**: Should fail verification
4. **Expired Certificates**: Should fail verification

## 🔍 Debugging

### Common Issues

1. **Certificate Not Found**:
   ```
   FileNotFoundError: Certificate file not found: serviceA.crt
   ```
   Solution: Run `python cert_generator.py` first

2. **SSL Verification Failed**:
   ```
   SSL: CERTIFICATE_VERIFY_FAILED
   ```
   Solution: Ensure CA certificate is valid and trusted

3. **Connection Refused**:
   ```
   ConnectionError: [Errno 61] Connection refused
   ```
   Solution: Start the server first with `python server.py`

### Logging

Both server and client include detailed logging:
- Server logs certificate verification details
- Client logs request/response information
- Test suite provides comprehensive test results

## 📚 Advanced Topics

### Certificate Inspection

Inspect generated certificates:

```python
from cryptography import x509
with open("serviceA.crt", "rb") as f:
    cert = x509.load_pem_x509_certificate(f.read())
    print(cert.subject)
    print(cert.issuer)
    print(cert.not_valid_after)
```

### Custom Certificate Attributes

Add custom attributes to certificates:

```python
# In cert_generator.py
builder = x509.CertificateBuilder()
builder.add_extension(
    x509.SubjectAlternativeName([x509.DNSName("service-a.local")]),
    critical=False
)
```

### Performance Considerations

- TLS handshake adds latency (~50-100ms)
- Certificate validation CPU overhead
- Consider connection pooling for high-throughput scenarios

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Submit a pull request

## 📄 License

This project is provided for educational purposes. Use in production requires additional security considerations.

## 🔗 Related Resources

- [SPIFFE Specification](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE.md)
- [Istio mTLS Documentation](https://istio.io/latest/docs/tasks/security/mutual-tls/)
- [Envoy TLS Configuration](https://www.envoyproxy.io/docs/envoy/latest/configuration/security/tls)
- [Python ssl Module](https://docs.python.org/3/library/ssl.html)

---

⚡ **Next Level**: If you want to go deeper, explore:
- mTLS with Envoy sidecars
- SPIFFE + SPIRE setup
- Istio automatic mTLS
- Certificate rotation systems
- Security attack scenarios and mitigations
