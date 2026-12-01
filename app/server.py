import http.server
import ssl

class VulnerableHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-type", "text/plain")
        self.end_headers()
        self.wfile.write(b"PQC CBOM Gate Target: Running Classical RSA-2048\n")

server = http.server.HTTPServer(("localhost", 8443), VulnerableHandler)

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(certfile="app/server.crt", keyfile="app/server.key")
server.socket = context.wrap_socket(server.socket, server_side=True)

print("Serving HTTPS on https://localhost:8443 (Press Ctrl+C to stop)")
server.serve_forever()