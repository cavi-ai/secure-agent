import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import unquote

import build
import publish


class ReleaseHost:
    """In-memory Forgejo release host serving the four requests the publisher makes."""

    def __init__(self, test, commit, repository="example/product", existing=None, unavailable=(), token="fixture-token", **state):
        self.repository, self.commit, self.token = repository, commit, token
        self.release = {"id": 7, "tag_name": "v1.2.3", "draft": False, "prerelease": False,
                        "html_url": f"https://example.invalid/{repository}/releases/tag/v1.2.3", **state}
        self.assets = dict(existing or {})
        self.unavailable = set(unavailable)
        self.requests, self.uploads = [], []
        host = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                host.handle(self, "GET")

            def do_POST(self):
                host.handle(self, "POST")

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        test.addCleanup(thread.join)
        test.addCleanup(self.server.server_close)
        test.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def handle(self, request, method):
        self.requests.append((method, request.path))
        body = request.rfile.read(int(request.headers.get("Content-Length") or 0))
        if request.headers.get("Authorization") != f"token {self.token}":
            return self.reply(request, 401, b'{"message":"invalid token"}')
        api = f"/api/v1/repos/{self.repository}"
        download = f"/{self.repository}/releases/download/v1.2.3/"
        path, _, query = request.path.partition("?")
        if method == "GET" and path == f"{api}/releases/tags/v1.2.3":
            release = {**self.release, "assets": [{"id": index, "name": name} for index, name in enumerate(self.assets)]}
            return self.reply(request, 200, json.dumps(release).encode())
        if method == "GET" and path == f"{api}/tags/v1.2.3":
            return self.reply(request, 200, json.dumps({"name": "v1.2.3", "commit": {"sha": self.commit}}).encode())
        if method == "GET" and path.startswith(download):
            name = unquote(path.removeprefix(download))
            if name in self.assets and name not in self.unavailable:
                return self.reply(request, 200, self.assets[name], "application/octet-stream")
        if method == "POST" and path == f"{api}/releases/{self.release['id']}/assets" and query.startswith("name="):
            if request.headers.get("Content-Type") != "application/octet-stream":
                return self.reply(request, 415, b'{"message":"unsupported media type"}')
            name = unquote(query.removeprefix("name="))
            if name in self.assets:
                return self.reply(request, 409, b'{"message":"asset exists"}')
            self.assets[name] = body
            self.uploads.append(name)
            return self.reply(request, 201, json.dumps({"name": name}).encode())
        return self.reply(request, 404, b'{"message":"not found"}')

    def reply(self, request, status, body, content_type="application/json"):
        request.send_response(status)
        request.send_header("Content-Type", content_type)
        request.send_header("Content-Length", str(len(body)))
        request.end_headers()
        request.wfile.write(body)


class ReleaseDocumentationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        # A synthetic commit in a disposable fixture repository. Product tags,
        # signatures, hooks and history are never touched by these tests.
        tree = self.git("hash-object", "-t", "tree", "-w", "--stdin", body="")
        commit = f"tree {tree}\nauthor Fixture <fixture@example.com> 1767225600 +0000\ncommitter Fixture <fixture@example.com> 1767225600 +0000\n\nfixture\n"
        self.commit = self.git("hash-object", "-t", "commit", "-w", "--stdin", body=commit)
        self.git("update-ref", "refs/heads/fixture", self.commit)
        self.git("symbolic-ref", "HEAD", "refs/heads/fixture")
        self.git("update-ref", "refs/tags/v1.2.3", self.commit)
        (self.root / ".git/info/exclude").write_text("dist/\n")
        self.addCleanup(patch.stopall)
        patch.object(build, "ROOT", self.root).start()
        # Fixture requests reach the loopback host even when a proxy is configured.
        patch.dict(os.environ, {"no_proxy": "127.0.0.1"}).start()
        self.manifest, self.epoch = build.identity("1.2.3", "v1.2.3")
        self.directory = self.root / "dist/content"
        self.directory.mkdir(parents=True)
        (self.directory / "readme.md").write_text("# Fixture documentation\n")
        nav = {"title": "Secure Agent", "version": "1.2.3", "sections": [{"title": "Start", "pages": [{"title": "Overview", "path": "readme.md"}]}]}
        (self.directory / "navigation.json").write_text(json.dumps(nav))
        self.seal()
        self.archive = build.archive(self.directory, self.manifest, self.epoch)
        self.sidecar = Path(str(self.archive) + ".sha256")
        self.envelope = self.archive.with_name("secure-agent-docs-v1.2.3.release.json")
        self.assets = [self.archive, self.sidecar, self.envelope]

    def git(self, *args, body=None):
        return subprocess.run(["git", "-C", str(self.root), *args], input=body,
                              text=True, capture_output=True, check=True).stdout.strip()

    def seal(self):
        manifest = {**self.manifest, "contentSha256": build.digest(self.directory)}
        (self.directory / "manifest.json").write_text(json.dumps(manifest))

    def checksum(self):
        self.sidecar.write_text(f"{hashlib.sha256(self.archive.read_bytes()).hexdigest()}  {self.archive.name}\n")

    def host(self, **options):
        return ReleaseHost(self, options.pop("commit", self.commit), **options)

    def publish(self, host, token="fixture-token"):
        publish.publish("v1.2.3", host.repository, self.assets, host.url, token)

    def test_verify_actual_tag_archive_and_default_preview_has_no_remote_calls(self):
        self.assertEqual(publish.verify_release("v1.2.3"), self.assets)
        host = self.host()
        with patch.dict(os.environ, {"FORGEJO_TOKEN": "fixture-token", "GITHUB_SERVER_URL": host.url}), patch.object(sys, "argv", ["publish.py", "--tag", "v1.2.3"]):
            publish.main()
        self.assertEqual(host.requests, [])

    def test_bad_checksum_and_wrong_embedded_commit_are_rejected(self):
        self.sidecar.write_text("invalid checksum\n")
        with self.assertRaisesRegex(ValueError, "checksum"):
            publish.verify_release("v1.2.3")
        self.manifest["source"]["commit"] = "b" * 40
        self.manifest["release"]["commit"] = "b" * 40
        self.seal()
        self.archive.unlink()
        self.sidecar.unlink()
        self.envelope.unlink()
        build.archive(self.directory, self.manifest, self.epoch)
        with self.assertRaisesRegex(ValueError, "checked-out product tag"):
            publish.verify_release("v1.2.3")

    def test_dirty_checkout_and_tag_moved_to_other_commit_are_rejected(self):
        (self.root / "untracked.txt").write_text("fixture change")
        with self.assertRaisesRegex(ValueError, "clean checkout"):
            publish.verify_release("v1.2.3")
        (self.root / "untracked.txt").unlink()
        tree = self.git("rev-parse", "HEAD^{tree}")
        body = f"tree {tree}\nauthor Fixture <fixture@example.com> 1767225601 +0000\ncommitter Fixture <fixture@example.com> 1767225601 +0000\n\nanother fixture\n"
        other = self.git("hash-object", "-t", "commit", "-w", "--stdin", body=body)
        self.git("update-ref", "refs/tags/v1.2.3", other)
        with self.assertRaisesRegex(ValueError, "does not identify HEAD"):
            publish.verify_release("v1.2.3")

    def test_unsafe_or_duplicate_archive_entries_are_rejected(self):
        for name, kind in [("../escape", tarfile.REGTYPE), ("docs/secure-agent/v1.2.3/link", tarfile.SYMTYPE), ("docs/secure-agent/v9.9.9/readme.md", tarfile.REGTYPE), ("duplicate", tarfile.REGTYPE)]:
            with self.subTest(name=name):
                with tarfile.open(self.archive, "w:gz") as archive:
                    names = ["docs/secure-agent/v1.2.3/readme.md"] * 2 if name == "duplicate" else [name]
                    for entry in names:
                        info = tarfile.TarInfo(entry)
                        info.type, info.size = kind, 0
                        archive.addfile(info, io.BytesIO())
                self.checksum()
                with self.assertRaisesRegex(ValueError, "archive entry"):
                    publish.verify_release("v1.2.3")

    def test_upload_stores_exact_bytes_and_leaves_present_assets_untouched(self):
        present = self.archive.read_bytes()
        host = self.host(existing={self.archive.name: present})
        self.publish(host)
        self.assertEqual(host.uploads, [self.sidecar.name, self.envelope.name])
        self.assertEqual(host.assets, {self.archive.name: present,
                                       self.sidecar.name: self.sidecar.read_bytes(),
                                       self.envelope.name: self.envelope.read_bytes()})

    def test_identical_assets_are_an_idempotent_noop(self):
        existing = {asset.name: asset.read_bytes() for asset in self.assets}
        host = self.host(existing=existing)
        self.publish(host)
        self.assertEqual(host.uploads, [])
        self.assertEqual(host.assets, existing)

    def test_mismatched_asset_prevents_all_uploads(self):
        for asset in self.assets:
            with self.subTest(asset=asset.name):
                host = self.host(existing={asset.name: b"different bytes"})
                with self.assertRaisesRegex(ValueError, "refusing overwrite"):
                    self.publish(host)
                self.assertEqual(host.uploads, [])
                self.assertEqual(host.assets, {asset.name: b"different bytes"})

    def test_draft_prerelease_or_mismatched_release_refuses_upload(self):
        for state in [{"draft": True}, {"prerelease": True}, {"tag_name": "v9.9.9"}]:
            with self.subTest(state=state):
                host = self.host(**state)
                with self.assertRaisesRegex(ValueError, "published stable release"):
                    self.publish(host)
                self.assertEqual(host.assets, {})

    def test_remote_tag_change_prevents_upload(self):
        host = self.host(commit="b" * 40)
        with self.assertRaisesRegex(ValueError, "remote product tag"):
            self.publish(host)
        self.assertEqual(host.assets, {})

    def test_existing_asset_download_failure_does_not_trigger_upload(self):
        present = self.archive.read_bytes()
        host = self.host(existing={self.archive.name: present}, unavailable={self.archive.name})
        with self.assertRaisesRegex(ValueError, r"GET /example/product/releases/download/v1\.2\.3/.* HTTP 404"):
            self.publish(host)
        self.assertEqual(host.uploads, [])
        self.assertEqual(host.assets, {self.archive.name: present})

    def test_rejected_token_is_an_error_that_does_not_reveal_the_token(self):
        host = self.host()
        with self.assertRaisesRegex(ValueError, "HTTP 401") as raised:
            self.publish(host, token="wrong-secret-token")
        self.assertNotIn("wrong-secret-token", str(raised.exception))
        self.assertEqual(host.assets, {})

    def test_envelope_and_archive_provenance_must_match(self):
        envelope = json.loads(self.envelope.read_text())
        envelope["artifact"]["sha256"] = "a" * 64
        self.envelope.write_text(json.dumps(envelope))
        with self.assertRaisesRegex(ValueError, "release envelope"):
            publish.verify_release("v1.2.3")
        with tarfile.open(self.archive) as source:
            members = [(member, source.extractfile(member).read()) for member in source]
        with tarfile.open(self.archive, "w:gz", format=tarfile.USTAR_FORMAT) as target:
            for member, body in members:
                if member.name == "cavi-release.json":
                    metadata = json.loads(body)
                    metadata["commit"] = "b" * 40
                    body = json.dumps(metadata).encode()
                    member.size = len(body)
                target.addfile(member, io.BytesIO(body))
        self.checksum()
        with self.assertRaisesRegex(ValueError, "cavi-release.json"):
            publish.verify_release("v1.2.3")

    def test_publish_without_forgejo_token_exits_before_any_request(self):
        host = self.host(repository="cavi-ai/secure-agent")
        argv = ["publish.py", "--tag", "v1.2.3", "--repo", "cavi-ai/secure-agent", "--server", host.url, "--publish"]
        with patch.dict(os.environ, {"no_proxy": "127.0.0.1"}, clear=True), patch.object(sys, "argv", argv), patch.object(sys, "stderr", io.StringIO()) as stderr:
            with self.assertRaises(SystemExit):
                publish.main()
        self.assertIn("FORGEJO_TOKEN", stderr.getvalue())
        self.assertEqual(host.requests, [])

    def test_github_workflow_uses_github_release_commands(self):
        argv = ["publish.py", "--tag", "v1.2.3", "--repo", "cavi-ai/secure-agent", "--publish"]
        environment = {"GITHUB_SERVER_URL": "https://github.com", "GH_TOKEN": "fixture-token"}
        release = json.dumps({"tagName": "v1.2.3", "isDraft": False, "isPrerelease": False, "assets": []})
        with patch.dict(os.environ, environment, clear=True), patch.object(sys, "argv", argv), patch.object(publish, "gh", side_effect=[release, self.commit, ""]) as github:
            publish.main()
        self.assertEqual([call.args[:2] for call in github.call_args_list],
                         [("release", "view"), ("api", "repos/cavi-ai/secure-agent/commits/v1.2.3"), ("release", "upload")])
        self.assertEqual(github.call_args.args[3:-2], tuple(map(str, self.assets)))

    def test_notification_requires_publication_and_dispatch_token_before_remote_calls(self):
        host = self.host(repository="cavi-ai/secure-agent")
        for args in [["--notify-cavi-home"], ["--publish", "--repo", "cavi-ai/secure-agent", "--notify-cavi-home"], ["--publish", "--repo", "example/product"]]:
            with patch.dict(os.environ, {"FORGEJO_TOKEN": "fixture-token"}, clear=True), patch.object(sys, "argv", ["publish.py", "--tag", "v1.2.3", "--server", host.url, *args]), patch.object(publish, "gh") as dispatch:
                with self.assertRaises(SystemExit):
                    publish.main()
                dispatch.assert_not_called()
        self.assertEqual(host.requests, [])

    def test_notification_follows_successful_publication_and_uses_verified_envelope(self):
        host = self.host(repository="cavi-ai/secure-agent")
        assets_at_dispatch = []
        argv = ["publish.py", "--tag", "v1.2.3", "--repo", "cavi-ai/secure-agent", "--server", host.url, "--publish", "--notify-cavi-home"]
        environment = {"CONSUMER_DISPATCH_TOKEN": "dispatch-token", "FORGEJO_TOKEN": "fixture-token"}
        with patch.object(publish, "gh", side_effect=lambda *args, **kwargs: assets_at_dispatch.append(sorted(host.assets))) as dispatch, patch.dict(os.environ, environment), patch.object(sys, "argv", argv):
            publish.main()
        self.assertEqual(assets_at_dispatch, [sorted(asset.name for asset in self.assets)])
        self.assertEqual(dispatch.call_args.args, ("api", "--method", "POST", "repos/cavi-ai/cavi-home/dispatches", "--input", "-"))
        self.assertEqual(json.loads(dispatch.call_args.kwargs["body"]), {"event_type": "cavi-oss-release", "client_payload": json.loads(self.envelope.read_text())})
        self.assertEqual(dispatch.call_args.kwargs["token"], "dispatch-token")

    def test_failed_publication_does_not_dispatch_and_failed_dispatch_is_an_error(self):
        argv = ["publish.py", "--tag", "v1.2.3", "--repo", "cavi-ai/secure-agent",
                "--server", publish.DEFAULT_SERVER, "--publish", "--notify-cavi-home"]
        with patch.dict(os.environ, {"CONSUMER_DISPATCH_TOKEN": "dispatch-token", "FORGEJO_TOKEN": "fixture-token"}), patch.object(sys, "argv", argv):
            with patch.object(publish, "publish", side_effect=ValueError("upload failed")), patch.object(publish, "notify_cavi_home") as notify:
                with self.assertRaisesRegex(ValueError, "upload failed"):
                    publish.main()
                notify.assert_not_called()
            with patch.object(publish, "publish"), patch.object(publish, "gh", side_effect=ValueError("dispatch failed")):
                with self.assertRaisesRegex(ValueError, "dispatch failed"):
                    publish.main()


if __name__ == "__main__":
    unittest.main()
