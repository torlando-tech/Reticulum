"""Streaming receive: parts are decrypted, decompressed and persisted as they
arrive, so assembly must never hold the full payload in memory."""
import bz2
import hashlib
import os
import tempfile
import threading
import tracemalloc
import unittest
from unittest import mock

import RNS
from RNS.Cryptography import Token
from RNS.Resource import Resource
from RNS.vendor import umsgpack


class StreamLinkStub:
    ACTIVE = 0x01

    def __init__(self):
        self.concluded = []
        self.status = StreamLinkStub.ACTIVE
        self.incoming_resources = []
        self.rtt = 0.1

    def resource_concluded(self, resource):
        self.concluded.append(resource.status)

    def cancel_incoming_resource(self, resource):
        pass

    def get_token(self):
        return self.token

    def teardown(self):
        pass


class ResourceStreamTests(unittest.TestCase):
    PART = 997  # deliberately not a multiple of the AES block size

    def make_stream_resource(self, payload, compressed=False, metadata=None):
        random_hash = b"r" * Resource.RANDOM_HASH_SIZE
        body = payload
        if metadata is not None:
            packed = umsgpack.packb(metadata)
            body = len(packed).to_bytes(3, "big") + packed + payload
        wire = random_hash + (bz2.compress(body) if compressed else body)

        token = Token(Token.generate_key())
        ciphertext = token.encrypt(wire)
        parts = [ciphertext[i:i + self.PART] for i in range(0, len(ciphertext), self.PART)]

        directory = tempfile.TemporaryDirectory(prefix="resource-stream-")
        self.addCleanup(directory.cleanup)

        resource = Resource.__new__(Resource)
        resource.status = Resource.TRANSFERRING
        resource.encrypted = True
        resource.compressed = compressed
        resource.max_decompressed_size = Resource.AUTO_COMPRESS_MAX_SIZE
        resource.hash = hashlib.sha256(body + random_hash).digest()
        resource.random_hash = random_hash
        resource.total_size = len(wire)
        resource.size = len(ciphertext)
        resource.received_count = 0
        resource.outstanding_parts = 0
        resource.total_parts = len(parts)
        resource.parts = [None] * len(parts)
        # Content-addressed map hashes, as the real transfer uses.
        resource.hashmap = [hashlib.sha256(p).digest()[:Resource.MAPHASH_LEN] for p in parts]
        resource.get_map_hash = lambda data: hashlib.sha256(data).digest()[:Resource.MAPHASH_LEN]
        resource.hashmap_height = len(parts)
        resource.window = 4
        resource.window_max = 4
        resource.window_min = 2
        resource.window_flexibility = 4
        resource.consecutive_completed_height = -1
        resource.waiting_for_hmu = False
        resource.receiving_part = False
        resource.receive_lock = threading.Lock()
        # Keep assembly under manual control; receive_part must not spawn it.
        resource.assembly_lock = True
        resource.req_resp = 1
        resource.req_sent = 1
        resource.req_sent_bytes = 0
        resource.rtt = 0.1
        resource.rtt_rxd_bytes = 0
        resource.rtt_rxd_bytes_at_part_req = 0
        resource.req_resp_rtt_rate = 1
        resource.req_data_rtt_rate = 1
        resource.fast_rate_rounds = 0
        resource.very_slow_rate_rounds = 0
        resource.max_retries = 16
        resource.retries_left = 16
        resource.watchdog_job = lambda: None
        resource.request_next = lambda: None
        resource.ensure_link = lambda: True
        resource._Resource__progress_callback = None
        resource.storagepath = os.path.join(directory.name, "resource")
        resource.meta_storagepath = resource.storagepath + ".meta"
        resource.has_metadata = metadata is not None
        resource.segment_index = resource.total_segments = 1
        resource.callback = None
        resource.next_segment = None
        resource.advertisement_packet = None
        resource.link = StreamLinkStub()
        resource.link.token = token

        # Streaming state, mirroring Resource.accept().
        resource.stream = token.stream_decryptor(resource.size)
        self.assertIsNotNone(resource.stream)
        resource.stream_file = open(resource.storagepath, "wb")
        resource.stream_flushed = -1
        resource.stream_hash = hashlib.sha256()
        resource.stream_proof = hashlib.sha256()
        resource.stream_rh = 0
        resource.stream_decomp = bz2.BZ2Decompressor() if compressed else None
        resource.stream_out_total = 0
        resource.stream_meta_header = b"" if metadata is not None else None
        resource.stream_meta_left = 0
        resource.stream_meta_file = None
        resource.stream_proof_bytes = None

        return resource, parts, payload

    def feed(self, resource, parts, order=None):
        order = order if order is not None else range(len(parts))
        with mock.patch.object(RNS, "Packet"), \
             mock.patch.object(RNS.Transport, "cache"):
            for i in order:
                packet = mock.Mock()
                packet.data = parts[i]
                packet.raw = parts[i]
                resource.receive_part(packet)
                if resource.status == Resource.CORRUPT:
                    return

    def conclude(self, resource, capture=None):
        if capture is not None:
            def cb(res):
                capture["data"] = res.data.read()
                capture["metadata"] = res.metadata
            resource.callback = cb
        with mock.patch.object(RNS, "Packet") as packet, \
             mock.patch.object(RNS.Transport, "cache"):
            resource.assemble()
        return packet

    def readback(self, resource):
        with open(resource.storagepath, "rb") as f:
            return f.read()

    def test_stream_assembles_uncompressed_payload(self):
        payload = os.urandom(300000)
        resource, parts, expected = self.make_stream_resource(payload)
        self.feed(resource, parts)
        capture = {}
        packet = self.conclude(resource, capture)
        self.assertEqual(Resource.COMPLETE, resource.status)
        self.assertEqual(expected, capture["data"])
        self.assertEqual(
            resource.hash + hashlib.sha256(payload + resource.hash).digest(),
            packet.call_args.args[1],
        )
        self.assertEqual([Resource.COMPLETE], resource.link.concluded)

    def test_stream_assembles_compressed_and_metadata_payload(self):
        payload = b"streaming payload\x00" * 50000
        metadata = {"name": "photo.jpg", "type": "image/jpeg"}
        resource, parts, expected = self.make_stream_resource(
            payload, compressed=True, metadata=metadata)
        self.feed(resource, parts)
        capture = {}
        self.conclude(resource, capture)
        self.assertEqual(Resource.COMPLETE, resource.status)
        self.assertEqual(expected, capture["data"])
        self.assertEqual(metadata, capture["metadata"])

    def test_stream_tolerates_out_of_order_parts_within_window(self):
        payload = os.urandom(120000)
        resource, parts, expected = self.make_stream_resource(payload)
        order = list(range(len(parts)))
        for i in range(0, len(order) - 1, 3):
            order[i], order[i + 1] = order[i + 1], order[i]
        self.feed(resource, parts, order)
        capture = {}
        self.conclude(resource, capture)
        self.assertEqual(Resource.COMPLETE, resource.status)
        self.assertEqual(expected, capture["data"])

    def test_stream_rejects_tampered_ciphertext(self):
        payload = os.urandom(50000)
        resource, parts, _ = self.make_stream_resource(payload)
        i = len(parts) - 2
        parts[i] = bytes([parts[i][0] ^ 0xFF]) + parts[i][1:]
        self.feed(resource, parts)
        # The tampered part fails its map-hash check and is never inserted, so
        # the stream stays incomplete and finalisation must reject the token.
        self.conclude(resource)
        self.assertEqual(Resource.CORRUPT, resource.status)
        self.assertFalse(os.path.exists(resource.storagepath))

    def test_stream_rejects_decompression_bomb(self):
        # Compresses to well over one part but decompresses far past the cap,
        # so the guard must trip mid-transfer, not only at finalisation.
        payload = os.urandom(50) * 200000
        resource, parts, _ = self.make_stream_resource(payload, compressed=True)
        resource.max_decompressed_size = 64 * 1024
        resource.cancel = mock.Mock()
        self.feed(resource, parts)
        self.assertEqual(Resource.CORRUPT, resource.status)
        resource.cancel.assert_called()

    def test_stream_bounds_memory_to_window_not_payload(self):
        size = 6 * 1024 * 1024
        payload = os.urandom(size)
        resource, parts, _ = self.make_stream_resource(payload)
        ciphertext = b"".join(parts)
        del parts, payload

        step = self.PART
        tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            with mock.patch.object(RNS, "Packet"), \
                 mock.patch.object(RNS.Transport, "cache"):
                for i in range(0, len(ciphertext), step):
                    packet = mock.Mock()
                    packet.data = ciphertext[i:i + step]
                    packet.raw = packet.data
                    resource.receive_part(packet)
                    if resource.status == Resource.CORRUPT:
                        break
                    if i % (step * 64) == 0:
                        # Emulate packet-object churn so freed part buffers
                        # cannot mask retention in later allocations.
                        packet.data = None
                resource.assemble()
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        self.assertEqual(Resource.COMPLETE, resource.status)
        # Streaming keeps only the reorder window and small buffers resident;
        # the payload itself never exists in memory as a whole.
        self.assertLess(peak, 2 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
