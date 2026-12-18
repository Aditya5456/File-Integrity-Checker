import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

from integrity_checker.notifications import WebhookNotifier


class WebhookNotifierTests(unittest.TestCase):
    def test_local_webhook_receives_json_and_bearer_token(self):
        received = {}
        completed = threading.Event()

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                received["payload"] = json.loads(self.rfile.read(length))
                received["authorization"] = self.headers.get("Authorization")
                self.send_response(204)
                self.end_headers()
                completed.set()

            def log_message(self, format, *args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server_thread = Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        notifier = WebhookNotifier(f"http://127.0.0.1:{server.server_port}/hook", token="test-token")
        try:
            notifier.notify({"type": "file_integrity_alert", "status": "MODIFIED"})
            self.assertTrue(completed.wait(3), "webhook was not delivered")
            self.assertEqual(received["payload"]["status"], "MODIFIED")
            self.assertEqual(received["authorization"], "Bearer test-token")
        finally:
            notifier.close()
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=2)

    def test_insecure_nonlocal_webhook_url_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            WebhookNotifier("http://example.com/hook")


if __name__ == "__main__":
    unittest.main()
