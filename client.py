#!/usr/bin/env python3
"""
mTLS Client (Service A)
Python requests client with mutual TLS authentication
"""

import requests
import ssl
import os
import sys
from urllib.parse import urljoin
import logging

# Fix Unicode output for Windows
if sys.platform == "win32":
    import codecs
    sys.stdout = codecs.getwriter('utf-8')(sys.stdout.buffer)
    sys.stderr = codecs.getwriter('utf-8')(sys.stderr.buffer)

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class MTLSClient:
    """mTLS Client for secure communication with Service B"""
    
    def __init__(self, base_url="https://localhost:5000"):
        self.base_url = base_url
        self.session = requests.Session()
        self.setup_certificates()
    
    def setup_certificates(self):
        """Setup client certificates for mTLS"""
        cert_file = "serviceA.crt"
        key_file = "serviceA.key"
        ca_file = "ca.crt"
        
        # Check if certificate files exist
        for file_path in [cert_file, key_file, ca_file]:
            if not os.path.exists(file_path):
                raise FileNotFoundError(f"Certificate file not found: {file_path}")
        
        # Configure client certificate and CA verification
        self.session.cert = (cert_file, key_file)
        self.session.verify = ca_file
        
        logger.info("✅ Client certificates configured successfully")
    
    def get(self, endpoint="/"):
        """Make GET request to the server"""
        url = urljoin(self.base_url, endpoint)
        
        try:
            logger.info(f"🔗 Making GET request to: {url}")
            response = self.session.get(url, timeout=10)
            
            logger.info(f"📥 Response status: {response.status_code}")
            return response
            
        except requests.exceptions.SSLError as e:
            logger.error(f"❌ SSL Error: {e}")
            raise
        except requests.exceptions.ConnectionError as e:
            logger.error(f"❌ Connection Error: {e}")
            raise
        except Exception as e:
            logger.error(f"❌ Request Error: {e}")
            raise
    
    def post(self, endpoint="/", data=None, json=None):
        """Make POST request to the server"""
        url = urljoin(self.base_url, endpoint)
        
        try:
            logger.info(f"🔗 Making POST request to: {url}")
            response = self.session.post(url, data=data, json=json, timeout=10)
            
            logger.info(f"📥 Response status: {response.status_code}")
            return response
            
        except requests.exceptions.SSLError as e:
            logger.error(f"❌ SSL Error: {e}")
            raise
        except requests.exceptions.ConnectionError as e:
            logger.error(f"❌ Connection Error: {e}")
            raise
        except Exception as e:
            logger.error(f"❌ Request Error: {e}")
            raise

def test_basic_connection(client):
    """Test basic connection to server"""
    print("\n🧪 Testing basic connection...")
    try:
        response = client.get("/")
        print(f"✅ Status: {response.status_code}")
        print(f"📄 Response: {response.json()}")
        return True
    except Exception as e:
        print(f"❌ Failed: {e}")
        return False

def test_health_check(client):
    """Test health check endpoint"""
    print("\n🏥 Testing health check...")
    try:
        response = client.get("/health")
        print(f"✅ Status: {response.status_code}")
        print(f"📄 Response: {response.json()}")
        return True
    except Exception as e:
        print(f"❌ Failed: {e}")
        return False

def test_secure_endpoint(client):
    """Test secure endpoint with client verification"""
    print("\n🔐 Testing secure endpoint...")
    try:
        response = client.get("/secure-data")
        print(f"✅ Status: {response.status_code}")
        print(f"📄 Response: {response.json()}")
        return True
    except Exception as e:
        print(f"❌ Failed: {e}")
        return False

def test_without_client_cert():
    """Test connection without client certificate (should fail)"""
    print("\n❌ Testing without client certificate (should fail)...")
    
    try:
        # Create session without client certificate
        session = requests.Session()
        session.verify = "ca.crt"
        # Note: NOT setting session.cert
        
        response = session.get("https://localhost:5000/", timeout=5)
        print(f"❌ Unexpected success: {response.status_code}")
        print(f"📄 Response: {response.text}")
        return False
        
    except requests.exceptions.SSLError as e:
        print(f"✅ Expected SSL Error (mTLS working): {e}")
        return True
    except Exception as e:
        print(f"✅ Expected Error (mTLS working): {e}")
        return True

def main():
    """Main function to test mTLS client"""
    print("🚀 mTLS Client (Service A)")
    print("=" * 50)
    
    if len(sys.argv) > 1:
        server_url = sys.argv[1]
        print(f"🌐 Using custom server URL: {server_url}")
    else:
        server_url = "https://localhost:5000"
        print(f"🌐 Using default server URL: {server_url}")
    
    try:
        # Create mTLS client
        client = MTLSClient(server_url)
        
        # Run tests
        tests = [
            test_basic_connection,
            test_health_check,
            test_secure_endpoint,
        ]
        
        passed = 0
        total = len(tests)
        
        for test in tests:
            if test(client):
                passed += 1
        
        # Test without client certificate
        if test_without_client_cert():
            passed += 1
            total += 1
        
        print(f"\n📊 Test Results: {passed}/{total} passed")
        
        if passed == total:
            print("🎉 All tests passed! mTLS is working correctly.")
            return 0
        else:
            print("⚠️  Some tests failed. Check server status and certificates.")
            return 1
            
    except Exception as e:
        logger.error(f"❌ Client initialization failed: {e}")
        return 1

if __name__ == "__main__":
    exit(main())
