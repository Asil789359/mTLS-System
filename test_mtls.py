#!/usr/bin/env python3
"""
Comprehensive mTLS Test Suite
Tests all aspects of the mTLS implementation
"""

import subprocess
import time
import signal
import os
import sys
import requests
import threading
import logging
from pathlib import Path

# Fix Unicode output for Windows
if sys.platform == "win32":
    import codecs
    sys.stdout = codecs.getwriter('utf-8')(sys.stdout.buffer)
    sys.stderr = codecs.getwriter('utf-8')(sys.stderr.buffer)

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class MTLSTestSuite:
    """Comprehensive test suite for mTLS implementation"""
    
    def __init__(self):
        self.server_process = None
        self.server_url = "https://localhost:5000"
        self.test_results = []
    
    def setup_prerequisites(self):
        """Check if all required files exist"""
        logger.info("🔍 Checking prerequisites...")
        
        required_files = [
            "ca.crt", "ca.key",
            "serviceA.crt", "serviceA.key", 
            "serviceB.crt", "serviceB.key",
            "server.py", "client.py"
        ]
        
        missing_files = []
        for file in required_files:
            if not os.path.exists(file):
                missing_files.append(file)
        
        if missing_files:
            logger.error(f"❌ Missing required files: {missing_files}")
            return False
        
        logger.info("✅ All required files found")
        return True
    
    def start_server(self):
        """Start the mTLS server in background"""
        logger.info("🚀 Starting mTLS server...")
        
        try:
            # Start server in background
            self.server_process = subprocess.Popen(
                [sys.executable, "server.py"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding='utf-8',
                errors='replace'
            )
            
            # Wait for server to start
            time.sleep(3)
            
            # Check if server is running
            if self.server_process.poll() is None:
                logger.info("✅ Server started successfully")
                return True
            else:
                stdout, stderr = self.server_process.communicate()
                logger.error(f"❌ Server failed to start: {stderr}")
                return False
                
        except Exception as e:
            logger.error(f"❌ Failed to start server: {e}")
            return False
    
    def stop_server(self):
        """Stop the mTLS server"""
        if self.server_process:
            logger.info("🛑 Stopping server...")
            try:
                self.server_process.terminate()
                self.server_process.wait(timeout=5)
                logger.info("✅ Server stopped")
            except subprocess.TimeoutExpired:
                self.server_process.kill()
                logger.warning("⚠️  Server force killed")
            except Exception as e:
                logger.error(f"❌ Error stopping server: {e}")
    
    def test_valid_mtls_connection(self):
        """Test valid mTLS connection with proper certificates"""
        logger.info("🧪 Testing valid mTLS connection...")
        
        try:
            result = subprocess.run(
                [sys.executable, "client.py"],
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='replace',
                timeout=30
            )
            
            success = result.returncode == 0 and "All tests passed" in result.stdout
            self.test_results.append({
                "test": "Valid mTLS Connection",
                "status": "PASS" if success else "FAIL",
                "details": result.stdout if success else result.stderr
            })
            
            if success:
                logger.info("✅ Valid mTLS connection test passed")
            else:
                logger.error(f"❌ Valid mTLS connection test failed: {result.stderr}")
            
            return success
            
        except subprocess.TimeoutExpired:
            logger.error("❌ Test timed out")
            self.test_results.append({
                "test": "Valid mTLS Connection",
                "status": "FAIL",
                "details": "Test timed out"
            })
            return False
        except Exception as e:
            logger.error(f"❌ Test failed: {e}")
            self.test_results.append({
                "test": "Valid mTLS Connection",
                "status": "FAIL",
                "details": str(e)
            })
            return False
    
    def test_invalid_client_cert(self):
        """Test connection with invalid client certificate"""
        logger.info("🧪 Testing invalid client certificate...")
        
        # Create a simple test script that tries to connect without proper cert
        test_script = '''
import requests
import ssl

try:
    # Try to connect without client certificate
    response = requests.get("https://localhost:5000/", verify="ca.crt", timeout=5)
    print("ERROR: Connection succeeded when it should have failed")
    exit(1)
except requests.exceptions.SSLError as e:
    print("SUCCESS: Connection properly rejected")
    exit(0)
except Exception as e:
    print(f"SUCCESS: Connection rejected with error: {e}")
    exit(0)
'''
        
        try:
            with open("temp_test.py", "w") as f:
                f.write(test_script)
            
            result = subprocess.run(
                [sys.executable, "temp_test.py"],
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='replace',
                timeout=10
            )
            
            success = result.returncode == 0
            self.test_results.append({
                "test": "Invalid Client Certificate",
                "status": "PASS" if success else "FAIL",
                "details": result.stdout if success else result.stderr
            })
            
            # Clean up
            os.remove("temp_test.py")
            
            if success:
                logger.info("✅ Invalid client certificate test passed")
            else:
                logger.error(f"❌ Invalid client certificate test failed: {result.stderr}")
            
            return success
            
        except Exception as e:
            logger.error(f"❌ Test failed: {e}")
            self.test_results.append({
                "test": "Invalid Client Certificate",
                "status": "FAIL",
                "details": str(e)
            })
            return False
    
    def test_certificate_validation(self):
        """Test certificate validation and extraction"""
        logger.info("🧪 Testing certificate validation...")
        
        test_script = '''
import requests
import json

try:
    response = requests.get(
        "https://localhost:5000/",
        cert=("serviceA.crt", "serviceA.key"),
        verify="ca.crt",
        timeout=5
    )
    
    data = response.json()
    
    # Check if client info is present
    if "client" in data and data["client"].get("verified"):
        print("SUCCESS: Client certificate properly validated")
        print(f"Client CN: {data['client'].get('common_name', 'N/A')}")
        exit(0)
    else:
        print("ERROR: Client certificate validation failed")
        exit(1)
        
except Exception as e:
    print(f"ERROR: {e}")
    exit(1)
'''
        
        try:
            with open("temp_cert_test.py", "w") as f:
                f.write(test_script)
            
            result = subprocess.run(
                [sys.executable, "temp_cert_test.py"],
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='replace',
                timeout=10
            )
            
            success = result.returncode == 0 and "SUCCESS" in result.stdout
            self.test_results.append({
                "test": "Certificate Validation",
                "status": "PASS" if success else "FAIL",
                "details": result.stdout if success else result.stderr
            })
            
            # Clean up
            os.remove("temp_cert_test.py")
            
            if success:
                logger.info("✅ Certificate validation test passed")
            else:
                logger.error(f"❌ Certificate validation test failed: {result.stderr}")
            
            return success
            
        except Exception as e:
            logger.error(f"❌ Test failed: {e}")
            self.test_results.append({
                "test": "Certificate Validation",
                "status": "FAIL",
                "details": str(e)
            })
            return False
    
    def run_all_tests(self):
        """Run all tests"""
        logger.info("🚀 Starting mTLS Test Suite")
        logger.info("=" * 50)
        
        # Check prerequisites
        if not self.setup_prerequisites():
            logger.error("❌ Prerequisites check failed")
            return False
        
        # Start server
        if not self.start_server():
            logger.error("❌ Failed to start server")
            return False
        
        try:
            # Run tests
            tests = [
                self.test_valid_mtls_connection,
                self.test_invalid_client_cert,
                self.test_certificate_validation,
            ]
            
            for test in tests:
                test()
                time.sleep(1)  # Brief pause between tests
            
            # Print results
            self.print_results()
            
            # Return overall success
            passed = sum(1 for result in self.test_results if result["status"] == "PASS")
            total = len(self.test_results)
            
            return passed == total
            
        finally:
            # Always stop server
            self.stop_server()
    
    def print_results(self):
        """Print test results"""
        logger.info("\n📊 Test Results")
        logger.info("=" * 50)
        
        for result in self.test_results:
            status_icon = "✅" if result["status"] == "PASS" else "❌"
            logger.info(f"{status_icon} {result['test']}: {result['status']}")
            if result["details"]:
                logger.info(f"   Details: {result['details']}")
        
        passed = sum(1 for result in self.test_results if result["status"] == "PASS")
        total = len(self.test_results)
        
        logger.info(f"\n📈 Summary: {passed}/{total} tests passed")
        
        if passed == total:
            logger.info("🎉 All tests passed! mTLS implementation is working correctly.")
        else:
            logger.warning("⚠️  Some tests failed. Please check the implementation.")

def main():
    """Main function"""
    test_suite = MTLSTestSuite()
    
    try:
        success = test_suite.run_all_tests()
        return 0 if success else 1
    except KeyboardInterrupt:
        logger.info("\n🛑 Test interrupted by user")
        test_suite.stop_server()
        return 1
    except Exception as e:
        logger.error(f"❌ Test suite failed: {e}")
        test_suite.stop_server()
        return 1

if __name__ == "__main__":
    exit(main())
