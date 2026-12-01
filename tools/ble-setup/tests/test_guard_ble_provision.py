import struct
import sys
import unittest
from pathlib import Path

ENROLL_DIR = Path(__file__).resolve().parents[1]
if str(ENROLL_DIR) not in sys.path:
    sys.path.insert(0, str(ENROLL_DIR))

import guard_ble_provision as ble
import pase_crypto


class GuardBleProvisionTests(unittest.TestCase):
    def test_aes128_ecb_fips197_vector(self) -> None:
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(pase_crypto.aes128_ecb_block(key, pt), expected)

    def test_parse_feaf_guard_info(self) -> None:
        # Synthetic Nest Guard (vendor 0x235A, product 0x000C, node 0x18b4300000000001)
        raw = bytes.fromhex("100100025a230c00010000000030b41800")
        info = ble.parse_feaf_guard_info(raw)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info["node_id"], 0x18B4300000000001)
        self.assertEqual(info["node_id_hex"], "18b4300000000001")
        self.assertEqual(info["status_flags"], 0)
        # Non-Guard device (product != 0x000C) returns None
        self.assertIsNone(ble.parse_feaf_guard_info(bytes.fromhex("1303c36369f920265ed7e97378cc3590cba50189")))

    def test_woble_framer_fragment_and_reassemble(self) -> None:
        tx = ble.WoBleFramer(max_frag=24)
        rx = ble.WoBleFramer(max_frag=24)
        # Simulate handshake ready
        ev, _, _ = rx.handle_rx_packet(bytes([0x6E, 0x6C, 0x03, 0xF7, 0x00, 0x06]))
        self.assertEqual(ev, "ready")
        self.assertTrue(rx.ready)

        payload = bytes(range(60))
        frags = tx.encode_weave_frame(payload)
        self.assertGreater(len(frags), 2)
        got = None
        for idx, (_seq, pkt) in enumerate(frags):
            ev, out, needs_ack = rx.handle_rx_packet(pkt)
            # Immediate ack only once the receive window (6, minus the handshake) is down to 1 slot.
            self.assertEqual(needs_ack, rx.local_win <= 1)
            if idx < len(frags) - 1:
                self.assertEqual(ev, "frag")
            else:
                self.assertEqual(ev, "frame")
                got = out
        self.assertEqual(got, payload)

    def test_woble_acks_handshake_and_respects_windows(self) -> None:
        # Real Nest Guard handshake response: BTP v3, fragment size 128, window 3.
        f = ble.WoBleFramer()
        ev, _, _ = f.handle_rx_packet(bytes.fromhex("6e6c03800003"))
        self.assertEqual(ev, "ready")
        self.assertEqual((f.window, f.max_frag), (3, 120))
        # The handshake indication is the Guard's seq 0 and must be acked by our first packet.
        self.assertTrue(f.has_unacked_rx)
        seq, pkt = f.build_packet(ble.WoBleFramer.F_START | ble.WoBleFramer.F_END, b"\x02\x00\xaa\xbb")
        self.assertEqual(seq, 0)
        self.assertEqual(pkt[:3], bytes([0x0D, 0x00, 0x00]))  # start|end|ack, ack=0, seq=0
        self.assertFalse(f.has_unacked_rx)
        self.assertEqual(f.local_win, 3)

        # Window 3: after 2 un-acked sends with nothing to piggyback, the last slot is reserved.
        f.build_packet(ble.WoBleFramer.F_START, b"x")
        self.assertEqual(f.remote_win, 1)
        self.assertFalse(f.can_send_data())
        # A stand-alone ack from the Guard (ack=1, its seq 1) reopens the window...
        ev, _, needs_ack = f.handle_rx_packet(bytes([0x08, 0x01, 0x01]))
        self.assertEqual(ev, "ack")
        self.assertEqual(f.remote_win, 3)
        # ...and is itself owed an ack, which rides on the next packet.
        self.assertTrue(f.has_unacked_rx)
        _, pkt = f.build_packet(ble.WoBleFramer.F_CONT | ble.WoBleFramer.F_END, b"y")
        self.assertEqual(pkt[:3], bytes([0x0E, 0x01, 0x02]))  # cont|end|ack, ack=1, seq=2

    def test_woble_fragments_fit_with_piggybacked_ack(self) -> None:
        f = ble.WoBleFramer(max_frag=24)
        f.handle_rx_packet(bytes.fromhex("6e6c03800003"))
        for flags, body in f.fragments(bytes(200)):
            f.has_unacked_rx = True  # worst case: every fragment carries an ack
            _, pkt = f.build_packet(flags, body)
            self.assertLessEqual(len(pkt), 24)

    def test_weave_session_encrypt_decrypt_roundtrip(self) -> None:
        client = ble.WeaveSession(0x99, 0x18B4300000000001, 0x2001)
        guard = ble.WeaveSession(0x18B4300000000001, 0x99, 0x2001)
        client.data_key = guard.data_key = bytes.fromhex("11" * 16)
        client.integrity_key = guard.integrity_key = bytes.fromhex("22" * 20)

        frame = client.encode_encrypted(0x00000003, 14, b"test-payload", eid=0x1005)
        decoded = guard.decode_authenticated(frame, expected_eid=0x1005)
        self.assertTrue(decoded["mic_ok"])
        self.assertEqual(decoded["prof"], 0x00000003)
        self.assertEqual(decoded["mtype"], 14)
        self.assertEqual(decoded["body"], b"test-payload")

    def test_wifi_network_info_and_identify_parser(self) -> None:
        tlv = ble.build_wifi_network_info("HomeWiFi", "supersecretpass")
        self.assertGreater(len(tlv), 20)
        with self.assertRaises(ValueError):
            ble.build_wifi_network_info("HomeWiFi", "short")
        # IdentifyResponse envelope containing tag 11 (fabric_id = 0x0011223344556677)
        ident = bytes.fromhex("d500000e000100") + bytes([0x27, 11]) + struct.pack("<Q", 0x0011223344556677) + bytes([0x18])
        self.assertEqual(ble.parse_identify_fabric_id(ident), 0x0011223344556677)

    def test_build_register_service_pair_account(self) -> None:
        sc = b"\xd5\x00\x01\x02"
        payload = ble.build_register_service_pair_account(0x18B4300100000001, b"my-home", sc, b"tok-123456")
        acct_len, sc_len, tok_len, init_len, svc_id = struct.unpack_from("<HHHHQ", payload, 0)
        self.assertEqual((acct_len, sc_len, tok_len, init_len), (7, 4, 10, 0))
        self.assertEqual(svc_id, 0x18B4300100000001)
        self.assertEqual(payload[16:], b"my-home" + sc + b"tok-123456")
        with self.assertRaises(ValueError):
            ble.build_register_service_pair_account(0x18B4300100000001, b"DUMMY-ACCOUNT-ID", sc, b"tok-123456")
        with self.assertRaises(ValueError):
            ble.build_register_service_pair_account(0x18B4300100000001, b"my-home", b"not-tlv", b"tok-123456")


if __name__ == "__main__":
    unittest.main()
