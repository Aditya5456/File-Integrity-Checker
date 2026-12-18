"""Optional asynchronous webhook notifications for integrity alerts."""

from __future__ import annotations

import json
import os
import queue
import threading
import time
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from typing import Callable


class WebhookNotifier:
    """Send JSON alert payloads to a configured HTTPS webhook in a worker thread."""

    def __init__(
        self,
        url: str,
        *,
        token: str | None = None,
        on_error: Callable[[str], None] | None = None,
        timeout: float = 5.0,
        max_queue: int = 128,
    ) -> None:
        parsed = urlparse(url)
        local_hosts = {"localhost", "127.0.0.1", "::1"}
        if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in local_hosts):
            raise ValueError("Webhook URL must use HTTPS (HTTP is allowed only for localhost).")
        if not parsed.hostname:
            raise ValueError("Webhook URL must include a valid host.")
        self.url = url
        self.token = token
        self.timeout = timeout
        self.on_error = on_error or (lambda message: None)
        self._queue: queue.Queue[dict | None] = queue.Queue(maxsize=max_queue)
        self._worker = threading.Thread(target=self._run, name="fic-webhook", daemon=True)
        self._closed = False
        self._worker.start()

    @classmethod
    def from_environment(cls, *, on_error: Callable[[str], None] | None = None) -> "WebhookNotifier | None":
        url = os.environ.get("FIC_WEBHOOK_URL", "").strip()
        if not url:
            return None
        token = os.environ.get("FIC_WEBHOOK_TOKEN")
        return cls(url, token=token, on_error=on_error)

    def notify(self, payload: dict) -> None:
        if self._closed:
            self.on_error("Webhook notifier is already closed; alert was not queued.")
            return
        try:
            self._queue.put_nowait(payload)
        except queue.Full:
            self.on_error("Webhook queue is full; an alert could not be queued.")

    def _send(self, payload: dict) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "file-integrity-checker/3"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = Request(self.url, data=data, headers=headers, method="POST")
        with urlopen(request, timeout=self.timeout) as response:
            if not 200 <= response.status < 300:
                raise RuntimeError(f"Webhook returned HTTP {response.status}.")

    def _run(self) -> None:
        while True:
            payload = self._queue.get()
            try:
                if payload is None:
                    return
                last_error: Exception | None = None
                for attempt in range(3):
                    try:
                        self._send(payload)
                        last_error = None
                        break
                    except Exception as exc:  # A failed notification must not kill monitoring.
                        last_error = exc
                        if attempt < 2:
                            time.sleep(0.5 * (2**attempt))
                if last_error is not None:
                    # Do not echo a request URL or token-bearing exception detail.
                    self.on_error(
                        f"Webhook delivery failed after 3 attempts ({type(last_error).__name__})."
                    )
            finally:
                self._queue.task_done()

    def close(self, *, join_timeout: float = 12.0) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._queue.put(None, timeout=1.0)
        except queue.Full:
            self.on_error("Webhook queue is full; pending notifications may not finish before shutdown.")
            return
        self._worker.join(timeout=join_timeout)
        if self._worker.is_alive():
            self.on_error("Webhook worker did not finish before shutdown timeout.")
