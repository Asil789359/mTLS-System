#!/usr/bin/env python3
"""
mTLS Server (Service B)
Python Flask server with mutual TLS authentication
"""

import ssl
import os
import sys
from flask import Flask, request, jsonify
import logging

# Fix Unicode output for Windows
if sys.platform == "win32":
    import codecs
    sys.stdout = codecs.getwriter('utf-8')(sys.stdout.buffer)
    sys.stderr = codecs.getwriter('utf-8')(sys.stderr.buffer)

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)

@app.route("/")
def hello():
    """Basic endpoint"""
    client_info = get_client_info()
    return jsonify({
        "message": "Hello from Service B (mTLS secured)",
        "client": client_info,
        "status": "success"
    })

@app.route("/health")
def health():
    """Health check endpoint"""
    return jsonify({"status": "healthy", "service": "Service B"})

@app.route("/secure-data")
def secure_data():
    """Secure endpoint that requires valid client certificate"""
    client_info = get_client_info()
    
    # Verify client certificate matches expected service
    if client_info.get('common_name') != 'serviceA':
        logger.warning(f"Unexpected client: {client_info.get('common_name')}")
        return jsonify({
            "error": "Unauthorized client",
            "status": "error"
        }), 403
    
    return jsonify({
        "message": "Secure data accessed successfully",
        "client": client_info,
        "data": "This is highly sensitive information",
        "status": "success"
    })

def get_client_info():
    """Extract client certificate information"""
    client_info = {}
    
    # Get client certificate from request
    if request.environ.get('SSL_CLIENT_VERIFY') == 'SUCCESS':
        client_info['verified'] = True
        client_info['subject'] = request.environ.get('SSL_CLIENT_S_DN', '')
        client_info['common_name'] = request.environ.get('SSL_CLIENT_S_DN_CN', '')
        client_info['issuer'] = request.environ.get('SSL_CLIENT_I_DN', '')
        client_info['serial'] = request.environ.get('SSL_CLIENT_M_SERIAL', '')
    else:
        client_info['verified'] = False
        client_info['error'] = 'No valid client certificate'
    
    return client_info

def create_ssl_context():
    """Create SSL context for mTLS"""
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    
    # Load server certificate and private key
    cert_file = "serviceB.crt"
    key_file = "serviceB.key"
    
    if not os.path.exists(cert_file) or not os.path.exists(key_file):
        raise FileNotFoundError(f"Server certificates not found: {cert_file}, {key_file}")
    
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    
    # 🔥 Require client certificate
    context.verify_mode = ssl.CERT_REQUIRED
    
    # Load CA certificate to verify client certificates
    ca_file = "ca.crt"
    if not os.path.exists(ca_file):
        raise FileNotFoundError(f"CA certificate not found: {ca_file}")
    
    context.load_verify_locations(ca_file)
    
    # Set strict verification options
    context.check_hostname = False  # We'll verify manually if needed
    context.verify_flags = ssl.VERIFY_DEFAULT
    
    logger.info("SSL context configured for mTLS")
    return context

if __name__ == "__main__":
    try:
        # Create SSL context
        ssl_context = create_ssl_context()
        
        logger.info("🚀 Starting Service B (mTLS server)")
        logger.info("📍 Server will run on https://localhost:5000")
        logger.info("🔒 mTLS is enabled - client certificate required")
        
        # Run the Flask app with SSL context
        app.run(
            host="0.0.0.0", 
            port=5000, 
            ssl_context=ssl_context,
            debug=True
        )
        
    except Exception as e:
        logger.error(f"❌ Failed to start server: {e}")
        exit(1)
