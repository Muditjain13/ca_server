from flask import Flask, request, jsonify
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from zeroconf import ServiceInfo, Zeroconf
import ssl
import datetime
import os
import socket
import atexit

_UTC = datetime.timezone.utc

def _now():
    return datetime.datetime.now(_UTC)

CA_KEY_FILE  = "ca_key.pem"
CA_CERT_FILE = "ca_cert.pem"

app = Flask(__name__)
ca_key  = None
ca_cert = None


def load_or_create_ca():
    global ca_key, ca_cert

    if os.path.exists(CA_KEY_FILE) and os.path.exists(CA_CERT_FILE):
        with open(CA_KEY_FILE, "rb") as f:
            ca_key = serialization.load_pem_private_key(f.read(), password=None)
        with open(CA_CERT_FILE, "rb") as f:
            ca_cert = x509.load_pem_x509_certificate(f.read())
        print("[CA] Loaded existing CA key and certificate")
    else:
        print("[CA] Generating new CA key and certificate...")
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        ca_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "SLDS-CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SLDS"),
        ])

        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(_now())
            .not_valid_after(_now() + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, key_cert_sign=True, crl_sign=True,
                    content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256())
        )

        with open(CA_KEY_FILE, "wb") as f:
            f.write(ca_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ))
        with open(CA_CERT_FILE, "wb") as f:
            f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
        print("[CA] CA key and certificate saved")


@app.route("/", methods=["GET"])
def dashboard():
    ca_expires = ca_cert.not_valid_after_utc.strftime("%Y-%m-%d") if ca_cert else "N/A"
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SLDS CA Server</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0f1117; color: #e0e0e0; min-height: 100vh; padding: 40px 20px; }}
  .container {{ max-width: 800px; margin: 0 auto; }}
  h1 {{ font-size: 1.8rem; color: #fff; margin-bottom: 8px; }}
  .subtitle {{ color: #888; margin-bottom: 32px; }}
  .status-card {{ background: #1a1d27; border: 1px solid #2a2d3a; border-radius: 8px; padding: 24px; margin-bottom: 24px; }}
  .status-row {{ display: flex; justify-content: space-between; padding: 12px 0; border-bottom: 1px solid #2a2d3a; }}
  .status-row:last-child {{ border-bottom: none; }}
  .status-label {{ color: #888; font-size: 0.9rem; }}
  .status-value {{ color: #fff; font-weight: 600; }}
  .value.active {{ color: #4ade80; }}
  .actions {{ display: flex; gap: 12px; flex-wrap: wrap; }}
  .btn {{ background: #238636; color: #fff; border: none; padding: 10px 16px; border-radius: 6px; cursor: pointer; font-size: 0.9rem; text-decoration: none; display: inline-block; }}
  .btn:hover {{ background: #2ea043; }}
  .btn.secondary {{ background: #30363d; }}
  .btn.secondary:hover {{ background: #3a3f47; }}
  .info {{ background: #1a1d27; border-left: 3px solid #60a5fa; padding: 16px; border-radius: 4px; margin-top: 20px; font-size: 0.85rem; color: #888; }}
  .dot {{ display: inline-block; width: 8px; height: 8px; background: #4ade80; border-radius: 50%; margin-right: 6px; animation: pulse 2s infinite; }}
  @keyframes pulse {{ 0%,100%{{opacity:1}} 50%{{opacity:.4}} }}
</style>
</head>
<body>
  <div class="container">
    <h1>🔐 SLDS Certificate Authority</h1>
    <p class="subtitle"><span class="dot"></span>Server running</p>

    <div class="status-card">
      <div class="status-row">
        <span class="status-label">Status</span>
        <span class="status-value active">Active</span>
      </div>
      <div class="status-row">
        <span class="status-label">Port</span>
        <span class="status-value">8443</span>
      </div>
      <div class="status-row">
        <span class="status-label">CA Certificate Valid Until</span>
        <span class="status-value">{ca_expires}</span>
      </div>
    </div>

    <div class="actions">
      <a href="/ca-cert" class="btn">Download CA Certificate</a>
      <a href="#" class="btn secondary" onclick="showAPI()">API Reference</a>
    </div>

    <div class="info">
      <strong>To register a device:</strong> POST a Certificate Signing Request (CSR) to <code>/register</code> with JSON payload: <code>{{"device_id": "...", "csr": "..."}}</code>
    </div>
  </div>

  <script>
    function showAPI() {{
      alert('POST /register\\n  - device_id: Device identifier\\n  - csr: PEM-formatted certificate signing request\\n\\nGET /ca-cert\\n  - Returns the CA certificate in PEM format');
    }}
  </script>
</body>
</html>"""
    return html, 200, {"Content-Type": "text/html"}


@app.route("/config", methods=["GET"])
def get_config():
    local_ip = _get_local_ip()
    return jsonify({"server": f"{local_ip}:8443", "ca_cert_url": f"https://{local_ip}:8443/ca-cert"}), 200


@app.route("/ca-cert", methods=["GET"])
def get_ca_cert():
    pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    return pem, 200, {"Content-Type": "application/x-pem-file"}


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True)
    if not data or "csr" not in data:
        return jsonify({"error": "Missing 'csr' field"}), 400

    device_id = data.get("device_id", "unknown")

    try:
        csr = x509.load_pem_x509_csr(data["csr"].encode())
    except Exception as exc:
        return jsonify({"error": f"Invalid CSR: {exc}"}), 400

    if not csr.is_signature_valid:
        return jsonify({"error": "CSR signature verification failed"}), 400

    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, device_id),
        ]))
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now())
        .not_valid_after(_now() + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=True,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    print(f"[CA] Issued certificate for: {device_id}")
    return jsonify({"certificate": cert_pem})


def _get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def _start_mdns(port: int):
    local_ip = _get_local_ip()
    info = ServiceInfo(
        "_http._tcp.local.",
        "ca._http._tcp.local.",
        addresses=[socket.inet_aton(local_ip)],
        port=port,
        properties={"version": "1"},
        server="ca.local.",
    )
    zc = Zeroconf()
    zc.register_service(info)
    print(f"[CA] mDNS: advertising 'ca.local' at {local_ip}:{port}")
    return zc, info


if __name__ == "__main__":
    load_or_create_ca()

    PORT = 8443
    try:
        zc, mdns_info = _start_mdns(PORT)
    except Exception as e:
        print(f"[CA] mDNS startup failed: {e}")
        zc, mdns_info = None, None

    local_ip = _get_local_ip()
    with open("server_config.txt", "w") as f:
        f.write(f"{local_ip}:{PORT}\n")
    print(f"[CA] Server config written to server_config.txt: {local_ip}:{PORT}")

    @atexit.register
    def _stop_mdns():
        if zc and mdns_info:
            try:
                zc.unregister_service(mdns_info)
                zc.close()
                print("[CA] mDNS service unregistered")
            except Exception:
                pass

    print("[CA] Starting HTTPS server on port 8443")
    app.run(host="0.0.0.0", port=PORT, ssl_context=(CA_CERT_FILE, CA_KEY_FILE))
