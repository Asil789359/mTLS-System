#!/usr/bin/env python3
"""
Certificate Generator for mTLS System Architecture
Creates CA, Service A (client), and Service B (server) certificates
"""

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import datetime
import ipaddress

def generate_ca():
    """Generate Certificate Authority (CA)"""
    print("🚀 Creating Certificate Authority (CA)")
    
    # Generate CA private key
    ca_private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    # Save CA private key
    with open("ca.key", "wb") as f:
        f.write(ca_private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    # Create CA certificate
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "CA"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "San Francisco"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "My Company"),
        x509.NameAttribute(NameOID.COMMON_NAME, "MyRootCA"),
    ])
    
    # Generate Authority Key Identifier for CA
    aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_private_key.public_key())
    ski = x509.SubjectKeyIdentifier.from_public_key(ca_private_key.public_key())
    
    ca_cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        ca_private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.utcnow()
    ).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=365)
    ).add_extension(
        x509.BasicConstraints(ca=True, path_length=None),
        critical=True,
    ).add_extension(
        ski,
        critical=False,
    ).add_extension(
        aki,
        critical=False,
    ).add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False
        ),
        critical=True,
    ).sign(ca_private_key, hashes.SHA256())
    
    # Save CA certificate
    with open("ca.crt", "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
    
    print("✅ CA created successfully!")
    return ca_private_key, ca_cert

def generate_service_cert(service_name, ca_private_key, ca_cert):
    """Generate service certificate signed by CA"""
    print(f"🔥 Generating {service_name} certificate")
    
    # Generate service private key
    service_private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    # Save service private key
    with open(f"{service_name}.key", "wb") as f:
        f.write(service_private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    # Create service certificate
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "CA"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "San Francisco"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "My Company"),
        x509.NameAttribute(NameOID.COMMON_NAME, service_name),
    ])
    
    # Add SAN (Subject Alternative Name) for localhost
    san = x509.SubjectAlternativeName([
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
    ])
    
    # Generate Key Identifiers
    ski = x509.SubjectKeyIdentifier.from_public_key(service_private_key.public_key())
    aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_private_key.public_key())
    
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        ca_cert.subject
    ).public_key(
        service_private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.utcnow()
    ).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=365)
    ).add_extension(
        san,
        critical=False,
    ).add_extension(
        ski,
        critical=False,
    ).add_extension(
        aki,
        critical=False,
    ).add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=True,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False
        ),
        critical=True,
    ).add_extension(
        x509.ExtendedKeyUsage([x509.ObjectIdentifier("1.3.6.1.5.5.7.3.1")]),  # serverAuth
        critical=False,
    ).sign(ca_private_key, hashes.SHA256())
    
    # Save service certificate
    with open(f"{service_name}.crt", "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    
    print(f"✅ {service_name} certificate created successfully!")
    return service_private_key, cert

def main():
    """Main function to generate all certificates"""
    print("🚀 mTLS Certificate Generator")
    print("=" * 50)
    
    try:
        # Generate CA
        ca_private_key, ca_cert = generate_ca()
        
        # Generate Service A (client) certificate
        generate_service_cert("serviceA", ca_private_key, ca_cert)
        
        # Generate Service B (server) certificate
        generate_service_cert("serviceB", ca_private_key, ca_cert)
        
        print("\n🎉 All certificates generated successfully!")
        print("📁 Files created:")
        print("   - ca.key, ca.crt (Certificate Authority)")
        print("   - serviceA.key, serviceA.crt (Client certificate)")
        print("   - serviceB.key, serviceB.crt (Server certificate)")
        
    except Exception as e:
        print(f"❌ Error generating certificates: {e}")
        return 1
    
    return 0

if __name__ == "__main__":
    exit(main())
