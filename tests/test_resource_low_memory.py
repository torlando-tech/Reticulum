import bz2
import math
import os
import shutil
import tempfile
import threading
import time
import tracemalloc
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import RNS
from RNS.Cryptography import Hashes
from RNS.Cryptography.Token import Token
from RNS.Identity import Identity
from RNS.Link import Link
from RNS.Resource import Resource, ResourceAdvertisement
from RNS.vendor import umsgpack


class FakePacket:
    PROOF = 0x03
    RESOURCE = 0x01
    RESOURCE_REQ = 0x03
    RESOURCE_PRF = 0x05
    RESOURCE_ICL = 0x06
    RESOURCE_RCL = 0x07
    RESOURCE_ADV = 0x02
    sent = []

    def __init__(self, link, data, packet_type=None, context=None):
        self.link = link
        self.data = data
        self.packet_type = packet_type
        self.context = context
        self.raw = data

    def pack(self):
        pass

    def send(self):
        FakePacket.sent.append(self)


class StubLink:
    def __init__(self, token=None):
        self.status = Link.ACTIVE
        self.token = token
        self.incoming_resources = []
        self.outgoing_resources = []
        self.rtt = 1.0
        self.mdu = Resource.SDU
        self.mtu = None
        self.traffic_timeout_factor = 1.0
        self.establishment_cost = 1.0
        self.expected_rate = 0
        self.last_resource_window = Resource.WINDOW
        self.last_resource_eifr = None
        self.callbacks = SimpleNamespace(resource_started=None)

    def get_token(self):
        return self.token

    def encrypt(self, plaintext):
        return self.token.encrypt(plaintext)

    def decrypt(self, ciphertext):
        return self.token.decrypt(ciphertext)

    def get_last_resource_window(self):
        return self.last_resource_window

    def get_last_resource_eifr(self):
        return self.last_resource_eifr

    def has_incoming_resource(self, resource):
        return resource in self.incoming_resources

    def register_incoming_resource(self, resource):
        self.incoming_resources.append(resource)

    def cancel_incoming_resource(self, resource):
        if resource in self.incoming_resources:
            self.incoming_resources.remove(resource)

    def cancel_outgoing_resource(self, resource):
        if resource in self.outgoing_resources:
            self.outgoing_resources.remove(resource)

    def resource_concluded(self, resource):
        pass

    def teardown(self):
        pass


class ResourceLowMemoryTests(unittest.TestCase):
    def setUp(self):
        FakePacket.sent = []
        self.tempdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tempdir, ignore_errors=True)
        self.addCleanup(tracemalloc.stop)

    def _make_resource(self, payload, compressed=False, metadata=None, low_memory=True, callback=None, segment_index=1, total_segments=1):
        random_hash = b"\x01\x02\x03\x04"
        metadata_bytes = b""
        if metadata is not None:
            packed = umsgpack.packb(metadata)
            metadata_bytes = len(packed).to_bytes(3, "big") + packed
        uncompressed_data = metadata_bytes + payload
        compressed_data = bz2.compress(uncompressed_data) if compressed else uncompressed_data
        plaintext = random_hash + compressed_data

        token = Token(os.urandom(32))
        ciphertext = token.encrypt(plaintext)

        resource = Resource.__new__(Resource)
        resource.status = Resource.TRANSFERRING
        resource.link = StubLink(token)
        resource.size = len(ciphertext)
        resource.total_size = len(uncompressed_data)
        resource.uncompressed_size = len(payload)
        resource.hash = Identity.full_hash(uncompressed_data + random_hash)
        resource.original_hash = resource.hash
        resource.random_hash = random_hash
        resource.hashmap_raw = b""
        resource.encrypted = True
        resource.compressed = compressed
        resource.has_metadata = metadata is not None
        resource.total_parts = int(math.ceil(resource.size / float(Resource.SDU)))
        resource.sdu = Resource.SDU
        resource.received_count = 0
        resource.outstanding_parts = 0
        resource.parts = [None] * resource.total_parts if not low_memory else None
        resource.hashmap = [None] * resource.total_parts if not low_memory else None
        resource.hashmap_height = 0
        resource.waiting_for_hmu = False
        resource.receiving_part = False
        resource.consecutive_completed_height = -1
        resource.window = Resource.WINDOW
        resource.window_max = Resource.WINDOW_MAX_SLOW
        resource.window_min = Resource.WINDOW_MIN
        resource.window_flexibility = Resource.WINDOW_FLEXIBILITY
        resource.last_activity = time.time()
        resource.started_transferring = resource.last_activity
        resource.rtt = 1.0
        resource.req_resp = None
        resource.req_sent = time.time() - 0.1
        resource.req_sent_bytes = 0
        resource.rtt_rxd_bytes = 0
        resource.rtt_rxd_bytes_at_part_req = 0
        resource.fast_rate_rounds = 0
        resource.very_slow_rate_rounds = 0
        resource.retries_left = Resource.MAX_RETRIES
        resource.max_retries = Resource.MAX_RETRIES
        resource.part_timeout_factor = Resource.PART_TIMEOUT_FACTOR
        resource.assembly_lock = True
        resource.callback = callback
        resource._Resource__progress_callback = None
        resource.storagepath = os.path.join(self.tempdir, "resource")
        resource.meta_storagepath = resource.storagepath + ".meta"
        resource.segment_index = segment_index
        resource.total_segments = total_segments
        resource.split = total_segments > 1
        resource.advertisement_packet = None
        resource.next_segment = None
        resource.initiator = False
        resource.max_decompressed_size = Resource.AUTO_COMPRESS_MAX_SIZE
        resource.receive_lock = threading.Lock()
        resource.low_memory = low_memory
        resource.low_memory_hashmap = bytearray(resource.total_parts * Resource.MAPHASH_LEN) if low_memory else None
        resource.low_memory_received = bytearray((resource.total_parts + 7) // 8) if low_memory else None
        resource.low_memory_reorder = {} if low_memory else None
        resource.low_memory_plaintext_file = open(resource.storagepath, "wb" if segment_index == 1 else "ab") if low_memory else None
        resource.low_memory_decryptor = token.stream_decryptor(resource.size) if low_memory else None
        resource.low_memory_hash = Hashes.ext_sha256() if low_memory else None
        resource.low_memory_proof = Hashes.ext_sha256() if low_memory else None
        resource.low_memory_decomp = bz2.BZ2Decompressor() if compressed and low_memory else None
        resource.low_memory_meta_header = b"" if metadata is not None and segment_index == 1 and low_memory else None
        resource.low_memory_meta_left = 0
        resource.low_memory_meta_file = None
        resource.low_memory_proof_bytes = None
        resource.low_memory_flushed = -1
        resource.low_memory_plain_unsynced = 0
        resource.low_memory_rh = 0
        resource.low_memory_out_total = 0
        resource.token = token
        resource.ciphertext = ciphertext
        resource.payload = payload
        resource.metadata_bytes = metadata_bytes
        self.addCleanup(self._close_resource_files, resource)
        return resource

    def _close_resource_files(self, resource):
        for attr in ("low_memory_plaintext_file", "low_memory_meta_file"):
            file_obj = getattr(resource, attr, None)
            if file_obj is not None:
                try: file_obj.close()
                except Exception: pass

    def _populate_hashmap(self, resource):
        for idx in range(resource.total_parts):
            part = resource.ciphertext[idx * resource.sdu:min((idx + 1) * resource.sdu, len(resource.ciphertext))]
            map_hash = resource.get_map_hash(part)
            if resource.low_memory:
                resource.low_memory_hashmap[idx * Resource.MAPHASH_LEN:(idx + 1) * Resource.MAPHASH_LEN] = map_hash
            else:
                resource.hashmap[idx] = map_hash
        resource.hashmap_height = resource.total_parts

    def _feed_parts(self, resource, order=None):
        resource.request_next = lambda: None
        resource.outstanding_parts = resource.total_parts
        indices = range(resource.total_parts) if order is None else order
        for idx in indices:
            part = resource.ciphertext[idx * resource.sdu:min((idx + 1) * resource.sdu, len(resource.ciphertext))]
            packet = SimpleNamespace(data=part, raw=part)
            resource.receive_part(packet)

    def _run_assembly(self, resource):
        if resource.status == Resource.CORRUPT:
            return
        with patch.object(RNS, "Packet", FakePacket), patch.object(RNS.Transport, "cache", lambda *args, **kwargs: None):
            resource.assemble()

    def test_low_memory_mode_is_off_by_default(self):
        self.assertFalse(Resource.LOW_MEMORY_MODE)

    def test_reticulum_config_option_sets_low_memory_mode(self):
        from RNS.Reticulum import Reticulum
        from RNS.vendor.configobj import ConfigObj
        config_path = os.path.join(self.tempdir, "config")
        with open(config_path, "w") as file_obj:
            file_obj.write("[reticulum]\nlow_memory_resource_receive = yes\n")
        reticulum = Reticulum.__new__(Reticulum)
        reticulum.config = ConfigObj(config_path)
        reticulum.requested_loglevel = None
        reticulum.requested_verbosity = None
        reticulum.shared_instance_type = None
        reticulum.use_af_unix = False
        reticulum.local_socket_path = None
        reticulum.rpc_key = None
        reticulum.is_shared_instance = False
        reticulum.is_standalone_instance = False
        previous_mode = Resource.LOW_MEMORY_MODE
        previous_configdir = Reticulum.configdir
        previous_queue_length = getattr(Reticulum, "_Reticulum__inbound_data_queue_length", None)
        Reticulum.configdir = self.tempdir
        Reticulum._Reticulum__inbound_data_queue_length = None
        configured_mode = None
        try:
            with patch.object(RNS.Transport, "ensure_identity", lambda: None), patch.object(Reticulum, "_Reticulum__start_local_interface", lambda self: None):
                reticulum._Reticulum__apply_config()
            configured_mode = Resource.LOW_MEMORY_MODE
        finally:
            Resource.LOW_MEMORY_MODE = previous_mode
            Reticulum.configdir = previous_configdir
            Reticulum._Reticulum__inbound_data_queue_length = previous_queue_length
        self.assertTrue(configured_mode)

    def test_link_get_token(self):
        link = Link.__new__(Link)
        link.token = None
        link.derived_key = os.urandom(32)
        token = link.get_token()
        self.assertIsInstance(token, Token)

        bad_link = Link.__new__(Link)
        bad_link.token = None
        bad_link.derived_key = b"invalid"
        self.assertIsNone(bad_link.get_token())

    def test_token_stream_decryptor(self):
        token = Token(os.urandom(32))
        plaintext = b"streaming token payload" * 100
        ciphertext = token.encrypt(plaintext)
        decryptor = token.stream_decryptor(len(ciphertext))
        self.assertIsNotNone(decryptor)
        output = b""
        for offset in range(0, len(ciphertext), 17):
            output += decryptor.update(ciphertext[offset:offset + 17])
        output += decryptor.finalize()
        self.assertEqual(output, plaintext)

        tampered = bytearray(ciphertext)
        tampered[-1] ^= 0x01
        decryptor = token.stream_decryptor(len(tampered))
        for offset in range(0, len(tampered), 17):
            decryptor.update(bytes(tampered[offset:offset + 17]))
        with self.assertRaises(ValueError):
            decryptor.finalize()

    def test_low_memory_uncompressed_receive(self):
        payload = os.urandom(4096)
        received = []
        def callback(resource):
            received.append(resource.data.read())
        resource = self._make_resource(payload, callback=callback)
        self._populate_hashmap(resource)
        self._feed_parts(resource)
        self._run_assembly(resource)
        self.assertEqual(resource.status, Resource.COMPLETE)
        self.assertEqual(received, [payload])
        self.assertFalse(os.path.exists(resource.storagepath))
        self.assertFalse(os.path.exists(resource.storagepath + ".ct"))
        self.assertFalse(resource.low_memory_reorder)

    def test_low_memory_compressed_with_metadata(self):
        payload = b"compressible payload " * 500
        metadata = {"name": "low-memory-test", "flag": True}
        received = []
        def callback(resource):
            received.append((resource.metadata, resource.data.read()))
        resource = self._make_resource(payload, compressed=True, metadata=metadata, callback=callback)
        self._populate_hashmap(resource)
        self._feed_parts(resource)
        self._run_assembly(resource)
        self.assertEqual(resource.status, Resource.COMPLETE)
        self.assertEqual(received, [(metadata, payload)])
        self.assertFalse(os.path.exists(resource.storagepath))
        self.assertFalse(os.path.exists(resource.meta_storagepath))
        self.assertFalse(os.path.exists(resource.storagepath + ".ct"))
        self.assertFalse(resource.low_memory_reorder)
        self.assertIsNone(resource.low_memory_decomp)
        self.assertIsNone(resource.low_memory_decryptor)
        self.assertIsNone(resource.low_memory_hashmap)
        self.assertIsNone(resource.low_memory_received)
        self.assertIsNone(resource.low_memory_hash)
        self.assertIsNone(resource.low_memory_proof)

    def test_low_memory_split_segment_appends_to_storagepath(self):
        first_payload = os.urandom(512)
        second_payload = os.urandom(768)
        storage_path = os.path.join(self.tempdir, "resource")
        with open(storage_path, "wb") as file_obj:
            file_obj.write(first_payload)
        received = []
        def callback(resource):
            received.append(resource.data.read())
        resource = self._make_resource(second_payload, callback=callback, segment_index=2, total_segments=2)
        self._populate_hashmap(resource)
        self._feed_parts(resource)
        self._run_assembly(resource)
        self.assertEqual(resource.status, Resource.COMPLETE)
        self.assertEqual(received, [first_payload + second_payload])
        self.assertFalse(os.path.exists(resource.storagepath))
        self.assertFalse(os.path.exists(resource.storagepath + ".ct"))
        self.assertFalse(resource.low_memory_reorder)

    def test_low_memory_out_of_order_parts(self):
        payload = os.urandom(4096)
        received = []
        def callback(resource):
            received.append(resource.data.read())
        resource = self._make_resource(payload, callback=callback)
        self._populate_hashmap(resource)
        order = []
        for start in range(0, resource.total_parts, Resource.WINDOW):
            end = min(start + Resource.WINDOW, resource.total_parts)
            order.extend(reversed(range(start, end)))
        self._feed_parts(resource, order=order)
        self._run_assembly(resource)
        self.assertEqual(resource.status, Resource.COMPLETE)
        self.assertEqual(received, [payload])

    def test_low_memory_rejects_tampered_token(self):
        payload = os.urandom(1024)
        resource = self._make_resource(payload)
        tampered = bytearray(resource.ciphertext)
        tampered[-1] ^= 0x01
        resource.ciphertext = bytes(tampered)
        self._populate_hashmap(resource)
        self._feed_parts(resource)
        self._run_assembly(resource)
        self.assertEqual(resource.status, Resource.CORRUPT)
        self.assertFalse(os.path.exists(resource.storagepath))
        self.assertFalse(os.path.exists(resource.storagepath + ".ct"))
        self.assertFalse(resource.low_memory_reorder)

    def test_low_memory_rejects_decompression_bomb(self):
        payload = b"A" * 4096
        resource = self._make_resource(payload, compressed=True)
        resource.max_decompressed_size = 100
        self._populate_hashmap(resource)
        self._feed_parts(resource)
        self._run_assembly(resource)
        self.assertEqual(resource.status, Resource.CORRUPT)
        self.assertFalse(os.path.exists(resource.storagepath))
        self.assertFalse(os.path.exists(resource.storagepath + ".ct"))
        self.assertFalse(resource.low_memory_reorder)
        self.assertIsNone(resource.low_memory_decomp)
        self.assertIsNone(resource.low_memory_decryptor)

    def test_low_memory_hashmap_update_and_request_next(self):
        payload = os.urandom(1024)
        resource = self._make_resource(payload)
        self._populate_hashmap(resource)
        hashmap_raw = b"".join(resource.low_memory_hashmap[idx * Resource.MAPHASH_LEN:(idx + 1) * Resource.MAPHASH_LEN] for idx in range(resource.total_parts))
        resource.hashmap_height = 0
        resource.low_memory_hashmap = bytearray(resource.total_parts * Resource.MAPHASH_LEN)
        resource.request_next = lambda: None
        resource._low_memory_hashmap_update(0, hashmap_raw)
        self.assertEqual(resource.hashmap_height, resource.total_parts)
        self.assertEqual(bytes(resource.low_memory_hashmap), hashmap_raw)

        resource.hashmap_height = min(resource.total_parts, Resource.WINDOW)
        resource.consecutive_completed_height = -1
        resource.window = min(resource.total_parts, Resource.WINDOW)
        resource.outstanding_parts = 0
        resource.waiting_for_hmu = False
        FakePacket.sent = []
        with patch.object(RNS, "Packet", FakePacket), patch.object(RNS.Transport, "cache", lambda *args, **kwargs: None):
            resource._low_memory_request_next()
        self.assertEqual(len(FakePacket.sent), 1)
        request_data = FakePacket.sent[0].data
        self.assertEqual(request_data[0], Resource.HASHMAP_IS_NOT_EXHAUSTED)
        self.assertEqual(request_data[1:1 + RNS.Identity.HASHLENGTH // 8], resource.hash)
        requested = request_data[1 + RNS.Identity.HASHLENGTH // 8:]
        self.assertEqual(requested, bytes(resource.low_memory_hashmap[:resource.window * Resource.MAPHASH_LEN]))
        self.assertEqual(resource.outstanding_parts, resource.window)

    def test_legacy_path_remains_available_when_low_memory_off(self):
        payload = os.urandom(1024)
        received = []
        def callback(resource):
            received.append(resource.data.read())
        resource = self._make_resource(payload, low_memory=False, callback=callback)
        self._populate_hashmap(resource)
        self._feed_parts(resource)
        self._run_assembly(resource)
        self.assertEqual(resource.status, Resource.COMPLETE)
        self.assertEqual(received, [payload])
        self.assertFalse(resource.low_memory)
        self.assertFalse(os.path.exists(resource.storagepath))

    def test_accept_activates_low_memory_mode(self):
        payload = os.urandom(128)
        token = Token(os.urandom(32))
        link = StubLink(token)
        with patch.object(RNS, "Packet", FakePacket):
            outgoing = Resource(payload, link, advertise=False, auto_compress=False)
        advertisement = ResourceAdvertisement(outgoing).pack()
        advertisement_packet = SimpleNamespace(plaintext=advertisement, link=link)
        FakePacket.sent = []
        previous_mode = Resource.LOW_MEMORY_MODE
        previous_resourcepath = getattr(RNS.Reticulum, "resourcepath", None)
        Resource.LOW_MEMORY_MODE = True
        RNS.Reticulum.resourcepath = self.tempdir
        try:
            with patch.object(RNS, "Packet", FakePacket), patch.object(RNS.Transport, "cache", lambda *args, **kwargs: None), patch.object(Resource, "watchdog_job", lambda self: None):
                accepted = Resource.accept(advertisement_packet, callback=None)
        finally:
            Resource.LOW_MEMORY_MODE = previous_mode
            if previous_resourcepath is None:
                delattr(RNS.Reticulum, "resourcepath")
            else:
                RNS.Reticulum.resourcepath = previous_resourcepath
        self.addCleanup(self._close_resource_files, accepted)
        self.assertIsNotNone(accepted)
        self.assertTrue(accepted.low_memory)
        self.assertIsNone(accepted.parts)
        self.assertIsNone(accepted.hashmap)
        self.assertEqual(len(accepted.low_memory_hashmap), accepted.total_parts * Resource.MAPHASH_LEN)
        self.assertEqual(len(accepted.low_memory_received), (accepted.total_parts + 7) // 8)
        self.assertIsNotNone(accepted.low_memory_decryptor)
        self.assertEqual(accepted.low_memory_reorder, {})
        self.assertFalse(os.path.exists(accepted.storagepath + ".ct"))
        self.assertIsNotNone(accepted.low_memory_plaintext_file)
        self.assertIn(accepted, link.incoming_resources)
        self.assertEqual(len(FakePacket.sent), 1)

    def test_accept_falls_back_when_stream_decryptor_unavailable(self):
        payload = os.urandom(128)
        token = Token(os.urandom(32))
        link = StubLink(token)
        with patch.object(RNS, "Packet", FakePacket):
            outgoing = Resource(payload, link, advertise=False, auto_compress=False)
        advertisement = ResourceAdvertisement(outgoing).pack()
        advertisement_packet = SimpleNamespace(plaintext=advertisement, link=link)
        FakePacket.sent = []
        previous_mode = Resource.LOW_MEMORY_MODE
        previous_resourcepath = getattr(RNS.Reticulum, "resourcepath", None)
        Resource.LOW_MEMORY_MODE = True
        RNS.Reticulum.resourcepath = self.tempdir
        try:
            with patch.object(Token, "stream_decryptor", lambda self, total_size: None), patch.object(RNS, "Packet", FakePacket), patch.object(RNS.Transport, "cache", lambda *args, **kwargs: None), patch.object(Resource, "watchdog_job", lambda self: None):
                accepted = Resource.accept(advertisement_packet, callback=None)
        finally:
            Resource.LOW_MEMORY_MODE = previous_mode
            if previous_resourcepath is None:
                delattr(RNS.Reticulum, "resourcepath")
            else:
                RNS.Reticulum.resourcepath = previous_resourcepath
        self.assertIsNotNone(accepted)
        self.assertFalse(accepted.low_memory)
        self.assertIsNotNone(accepted.parts)
        self.assertIsNotNone(accepted.hashmap)

    def test_low_memory_memory_profile(self):
        payload = os.urandom(1024 * 1024)
        resource = self._make_resource(payload)
        self._populate_hashmap(resource)
        resource.request_next = lambda: None
        resource.outstanding_parts = resource.total_parts
        tracemalloc.start()
        tracemalloc.reset_peak()
        for idx in range(resource.total_parts):
            part = resource.ciphertext[idx * resource.sdu:min((idx + 1) * resource.sdu, len(resource.ciphertext))]
            packet = SimpleNamespace(data=part, raw=part)
            resource.receive_part(packet)
        with patch.object(RNS, "Packet", FakePacket), patch.object(RNS.Transport, "cache", lambda *args, **kwargs: None):
            resource.assemble()
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.assertEqual(resource.status, Resource.COMPLETE)
        self.assertLess(peak, 1024 * 1024)
        self.assertIsNone(resource.parts)
        self.assertFalse(resource.low_memory_reorder)

    def test_low_memory_reorder_buffer_is_bounded_and_creates_no_ciphertext_file(self):
        payload = os.urandom((Resource.WINDOW_MAX - 1) * Resource.SDU)
        received = []
        def callback(resource):
            received.append(resource.data.read())
        resource = self._make_resource(payload, callback=callback)
        self.assertEqual(resource.total_parts, Resource.WINDOW_MAX)
        self._populate_hashmap(resource)
        resource.window = min(Resource.WINDOW_MAX, resource.total_parts)
        resource.request_next = lambda: None
        resource.outstanding_parts = resource.total_parts
        # Withhold part 0 so every later part waits in the reorder buffer.
        for idx in range(resource.total_parts - 1, 0, -1):
            part = resource.ciphertext[idx * resource.sdu:min((idx + 1) * resource.sdu, len(resource.ciphertext))]
            resource.receive_part(SimpleNamespace(data=part, raw=part))
            self.assertLessEqual(len(resource.low_memory_reorder), resource.window)
            self.assertFalse(os.path.exists(resource.storagepath + ".ct"))
        self.assertEqual(len(resource.low_memory_reorder), resource.total_parts - 1)

        first_part = resource.ciphertext[:resource.sdu]
        resource.receive_part(SimpleNamespace(data=first_part, raw=first_part))
        self.assertFalse(resource.low_memory_reorder)
        self._run_assembly(resource)
        self.assertEqual(resource.status, Resource.COMPLETE)
        self.assertEqual(received, [payload])
        self.assertFalse(os.path.exists(resource.storagepath + ".ct"))

    def test_low_memory_compressed_intermediate_segment_releases_streaming_state(self):
        payload = b"compressible segment payload " * 40000
        resource = self._make_resource(payload, compressed=True, segment_index=1, total_segments=2)
        self._populate_hashmap(resource)
        self._feed_parts(resource)
        self._run_assembly(resource)
        self.assertEqual(resource.status, Resource.COMPLETE)
        self.assertTrue(os.path.isfile(resource.storagepath))
        self.assertIsNone(resource.low_memory_decomp)
        self.assertIsNone(resource.low_memory_decryptor)
        self.assertIsNone(resource.low_memory_hashmap)
        self.assertIsNone(resource.low_memory_received)
        self.assertIsNone(resource.low_memory_hash)
        self.assertIsNone(resource.low_memory_proof)


if __name__ == "__main__":
    unittest.main(verbosity=2)
