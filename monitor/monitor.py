import socket
import ssl
import datetime
import time
import os
import json
import subprocess

# Configuration
LOGSTASH_HOST = os.environ.get('LOGSTASH_HOST', 'logstash')
LOGSTASH_PORT = int(os.environ.get('LOGSTASH_PORT', 5000))
CHECK_INTERVAL = int(os.environ.get('CHECK_INTERVAL', 3600)) # Default 1 hour
DOMAINS = os.environ.get('DOMAINS', 'google.com,example.com').split(',')

def get_certificate_info(hostname, port=443):
    context = ssl.create_default_context()
    conn = context.wrap_socket(socket.socket(socket.AF_INET), server_hostname=hostname)
    # 3 second timeout
    conn.settimeout(3.0)

    try:
        conn.connect((hostname, port))
        cert = conn.getpeercert()
        
        # Get Cipher and Protocol
        cipher = conn.cipher()
        protocol = conn.version()
        
        conn.close()

        # Parse expiry date
        not_after_str = cert['notAfter']
        # Format: May 30 12:00:00 2024 GMT
        ssl_date_fmt = r'%b %d %H:%M:%S %Y %Z'
        not_after = datetime.datetime.strptime(not_after_str, ssl_date_fmt)
        days_remaining = (not_after - datetime.datetime.utcnow()).days

        # Get Issuer (simplified)
        issuer = dict(x[0] for x in cert['issuer'])
        subject = dict(x[0] for x in cert['subject'])
        
        result = {
            "domain": hostname,
            "port": port,
            "status": "valid",
            "ssl_expiry_date": not_after.isoformat(),
            "days_remaining": days_remaining,
            "issuer_common_name": issuer.get('commonName', 'Unknown'),
            "subject_common_name": subject.get('commonName', 'Unknown'),
            "tls_version": protocol,
            "cipher_suite": cipher[0],
            "timestamp": datetime.datetime.utcnow().isoformat()
        }
        return result

    except Exception as e:
        print(f"Error checking {hostname}: {e}")
        return {
            "domain": hostname,
            "port": port,
            "status": "error",
            "error_message": str(e),
            "timestamp": datetime.datetime.utcnow().isoformat()
        }

def send_to_logstash(data):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((LOGSTASH_HOST, LOGSTASH_PORT))
        json_data = json.dumps(data) + '\n'
        sock.sendall(json_data.encode('utf-8'))
        sock.close()
        print(f"Sent data for {data.get('domain')} to Logstash")
    except Exception as e:
        print(f"Failed to send data to Logstash: {e}")

def main():
    print(f"Starting SSL Monitor. Checking domains: {DOMAINS}")
    print(f"Sending logs to {LOGSTASH_HOST}:{LOGSTASH_PORT}")

    while True:
        for domain in DOMAINS:
            domain = domain.strip()
            if not domain: continue
            
            # Allow port specification in domain string (e.g., example.com:8443)
            port = 443
            if ':' in domain:
                parts = domain.split(':')
                domain = parts[0]
                try:
                    port = int(parts[1])
                except ValueError:
                    pass

            print(f"Checking {domain}:{port}...")
            cert_info = get_certificate_info(domain, port)
            send_to_logstash(cert_info)
        
        print(f"Sleeping for {CHECK_INTERVAL} seconds...")
        time.sleep(CHECK_INTERVAL)

if __name__ == "__main__":
    main()
