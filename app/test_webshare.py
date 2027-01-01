"""Run with:  python -m unittest -v test_webshare"""
import hashlib
import http.client
import json
import os
import shutil
import ssl
import tempfile
import unittest
from pathlib import Path

import identity
import vault
import webshare


class WebShareTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.save = self.root / "saved"
        self.events = []
        identity.DATA_DIR = self.root / "appdata"  # never touch the real user folder
        self.share = webshare.WebShare(self.save, port=0,
                                       on_event=lambda k, i: self.events.append(k))
        self.share.start()
        self.cookie = None

    def tearDown(self):
        self.share.stop()
        shutil.rmtree(str(self.root), ignore_errors=True)

    def request(self, method, path, body=None, headers=None, cookie=True):
        context = ssl._create_unverified_context()  # the certificate is self-signed
        connection = http.client.HTTPSConnection("127.0.0.1", self.share.port,
                                                 context=context, timeout=10)
        sent = {"X-CipherLink": "1"}
        if cookie and self.cookie:
            sent["Cookie"] = self.cookie
        sent.update(headers or {})
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        try:
            connection.request(method, path, body=body, headers=sent)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def login(self):
        status, headers, _ = self.request("POST", "/api/login", {"code": self.share.code})
        self.assertEqual(status, 200)
        for flag in ("Secure", "HttpOnly", "SameSite=Strict"):
            self.assertIn(flag, headers["Set-Cookie"])
        self.cookie = headers["Set-Cookie"].split(";")[0]

    def start(self, name, size):
        status, _, body = self.request("POST", "/api/upload/start",
                                       {"name": name, "size": size, "modified": 1})
        self.assertEqual(status, 200, body)
        return json.loads(body)

    def put(self, upload, offset, data):
        status, _, body = self.request("PUT", "/api/upload/%s?offset=%d" % (upload["id"], offset),
                                       data)
        return status, json.loads(body)

    def test_page_is_public_but_data_is_not(self):
        self.assertEqual(self.request("GET", "/")[0], 200)
        self.assertEqual(self.request("GET", "/api/files")[0], 401)
        status = self.request("POST", "/api/upload/start", {"name": "a", "size": 1})[0]
        self.assertEqual(status, 401)

    def test_wrong_codes_lock_login(self):
        webshare.time.sleep, real = (lambda s: None), webshare.time.sleep
        try:
            for _ in range(webshare.MAX_FAILURES):
                self.assertEqual(self.request("POST", "/api/login", {"code": "nope"})[0], 403)
            self.assertEqual(self.request("POST", "/api/login",
                                          {"code": self.share.code})[0], 429)
        finally:
            webshare.time.sleep = real

    def test_computer_is_asked_before_uploads(self):
        asked, answer = [], [False]
        self.share.approve = lambda ip, files: asked.append(files) or answer[0]
        self.login()
        files = {"files": [{"name": "a.txt", "size": 1, "modified": 1},
                           {"name": "b.txt", "size": 1, "modified": 1}]}
        self.assertEqual(self.request("POST", "/api/upload/offer", files)[0], 403)
        status = self.request("POST", "/api/upload/start",
                              {"name": "a.txt", "size": 1, "modified": 1})[0]
        self.assertEqual(status, 400)
        self.assertEqual(list(self.save.glob("*.txt")), [])
        answer[0], asked[:] = True, []
        self.assertEqual(self.request("POST", "/api/upload/offer", files)[0], 200)
        for name in ("a.txt", "b.txt"):
            self.put(self.start(name, 1), 0, b"x")
        self.assertEqual(asked, [[("a.txt", 1), ("b.txt", 1)]])  # one question for both
        self.assertEqual(len(list(self.save.glob("*.txt"))), 2)

    def test_guessing_device_does_not_lock_out_others(self):
        webshare.time.sleep, real = (lambda s: None), webshare.time.sleep
        try:
            for _ in range(webshare.MAX_FAILURES):
                self.share.login("nope", "10.0.0.9")
            self.assertEqual(self.share.login(self.share.code, "10.0.0.9")[0], 429)
            self.assertEqual(self.share.login(self.share.code, "10.0.0.2")[0], 200)
        finally:
            webshare.time.sleep = real

    def test_certificate_stays_the_same(self):
        again = webshare.WebShare(self.save, port=0)
        again.start()
        try:
            self.assertEqual(again.fingerprint, self.share.fingerprint)
        finally:
            again.stop()

    def test_locked_uploads(self):
        vault.ITERATIONS = 1000
        self.share.stop()
        self.share = webshare.WebShare(self.save, port=0, lock_password="lock-password-1")
        self.share.start()
        self.login()
        data = b"PRIVATE PHOTO " * 300000
        upload = self.start("photo.raw", len(data))
        step = upload["chunk"]
        self.assertEqual(self.put(upload, 0, data[:step])[0], 200)
        self.assertEqual(self.start("photo.raw", len(data))["offset"], step)
        self.assertEqual(self.put(upload, step, data[step:2 * step])[0], 200)
        self.assertEqual(self.put(upload, 2 * step, data[2 * step:])[0], 200)
        for path in self.save.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"PRIVATE", path.read_bytes())
        opened = vault.Vault("lock-password-1").unlock(self.save / "photo.raw.locked")
        self.assertEqual(Path(opened).read_bytes(), data)

    def test_other_websites_cannot_post(self):
        self.login()
        status = self.request("POST", "/api/upload/start", {"name": "a", "size": 1},
                              headers={"X-CipherLink": "0"})[0]
        self.assertEqual(status, 403)

    def test_upload_resumes_after_interruption(self):
        self.login()
        data = os.urandom(5 * 1024 * 1024)
        upload = self.start("video.mp4", len(data))
        step = upload["chunk"]
        self.assertEqual(self.put(upload, 0, data[:step])[0], 200)
        resumed = self.start("video.mp4", len(data))  # as after a dropped connection
        self.assertEqual(resumed["offset"], step)
        status, reply = self.put(resumed, 0, data[:step])  # stale position is corrected
        self.assertEqual((status, reply["offset"]), (409, step))
        offset = step
        while offset < len(data):
            status, reply = self.put(resumed, offset, data[offset:offset + step])
            self.assertEqual(status, 200)
            offset = reply["offset"]
        self.assertEqual((self.save / "video.mp4").read_bytes(), data)
        self.assertIn("received", self.events)

    def test_names_cannot_escape_and_nothing_is_overwritten(self):
        self.login()
        (self.save / "note.txt").write_bytes(b"old")
        for name in ("../../note.txt", "..\\..\\note.txt"):
            upload = self.start(name, 3)
            self.put(upload, 0, b"new")
        self.assertEqual((self.save / "note.txt").read_bytes(), b"old")
        self.assertEqual((self.save / "note (1).txt").read_bytes(), b"new")
        self.assertFalse((self.root / "note.txt").exists())

    def test_too_much_data_is_refused(self):
        self.login()
        upload = self.start("small.bin", 3)
        self.assertEqual(self.put(upload, 0, b"1234")[0], 400)
        huge = b"x" * (webshare.CHUNK + 1)
        try:
            status = self.put(upload, 0, huge)[0]
        except (OSError, http.client.HTTPException):
            status = 413  # closed before the whole body was sent
        self.assertEqual(status, 413)

    def test_download_only_shared_files_with_resume(self):
        secret = self.root / "private.txt"
        secret.write_bytes(b"private")
        shared = self.root / "shared file.bin"
        shared.write_bytes(bytes(range(256)) * 100)
        self.share.share(shared)
        self.login()
        files = json.loads(self.request("GET", "/api/files")[2])["files"]
        self.assertEqual([f["name"] for f in files], ["shared file.bin"])
        url = "/api/download/" + files[0]["id"]
        self.assertEqual(self.request("GET", url, cookie=False)[0], 401)
        self.assertEqual(self.request("GET", url)[2], shared.read_bytes())
        status, _, body = self.request("GET", url, headers={"Range": "bytes=1000-"})
        self.assertEqual((status, body), (206, shared.read_bytes()[1000:]))
        self.assertEqual(self.request("GET", "/api/download/../private.txt")[0], 404)
        self.share.unshare(shared)
        self.assertEqual(self.request("GET", url)[0], 404)

    def test_fingerprint_matches_certificate(self):
        pem = ssl.get_server_certificate(("127.0.0.1", self.share.port))
        digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper()
        self.assertEqual(self.share.fingerprint.replace(":", ""), digest)

    def test_stop_closes_the_port(self):
        self.share.stop()
        with self.assertRaises(OSError):
            self.request("GET", "/")


if __name__ == "__main__":
    unittest.main()
