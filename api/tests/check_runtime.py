"""Contrôles sans données persistées. Exécuter dans le conteneur api via python -."""
import asyncio
from collections import Counter
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from app import archive, codec, hklib, ingest, privacy


class RuntimeTests(unittest.IsolatedAsyncioTestCase):
    def test_codec(self):
        self.assertEqual(codec.loads.__module__, "orjson")
        text = ''.join(map(chr, range(128))) + "éΩ💡\u2028"
        event = {"z": text, "a": 599, "b": ["\\", True, None]}
        self.assertEqual(codec.canonical(event), hklib.canonical_json(event))
        self.assertEqual(codec.loads(codec.canonical(event)), event)
        self.assertEqual(privacy.redact("é PASSWORD=exemple", Counter()), "é PASSWORD=[REDACTED:password]")

    def test_copy_fields(self):
        event = dict(log_id="f", timestamp="2026-01-01T00:00:00Z", source_type="db",
                     source_node="n\t\\N\n", event_type="normal", subject_id="subject",
                     actor="actor", src_ip="127.0.0.1", dst_ip="127.0.0.2", status=200,
                     action="test\r", free_text="abc\n\\N")
        clean = ingest.clean_event(event, lambda x: hklib.pseudonym("test", x), Counter())
        row = ingest.copy_rows("b", [clean], [bytes(32)]).decode()
        self.assertEqual(row.count("\n"), 1)
        self.assertEqual(len(row.split("\t")), 15)
        self.assertEqual(row.split("\t")[4], r"n\t\\N\n")

    async def test_independent_destinations(self):
        replicator = archive.Replicator(None, None)
        resume = asyncio.Event()

        async def write(node, *args):
            if node == "n2":
                await resume.wait()
            return {"version_id": node}

        replicator.write_node = write
        tasks = [asyncio.create_task(replicator.worker(n)) for n in archive.NODES]
        try:
            for i in range(12):
                replicator.enqueue(str(i), b"obj", b"manifest", "sha")
            for node in ("n1", "n3"):
                await asyncio.wait_for(replicator.queues[node].join(), 2)
            for i in range(12):
                self.assertEqual(set(replicator.to_record[str(i)]), {"n1", "n3"})
            resume.set()
            await asyncio.wait_for(replicator.queues["n2"].join(), 2)
            self.assertFalse(replicator.inflight)
            self.assertEqual(len(replicator.to_record), 12)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    def test_manifest_etag_mismatch(self):
        import hashlib
        obj = b"obj"
        client = SimpleNamespace()
        with patch.object(client, "put_object", create=True, side_effect=[
                SimpleNamespace(etag=hashlib.md5(obj).hexdigest(), version_id="v1"),
                SimpleNamespace(etag="bad", version_id="v2")]):
            with self.assertRaises(OSError):
                archive.put_pair(client, "b", obj, b"manifest")


if __name__ == "__main__":
    unittest.main(verbosity=2)
