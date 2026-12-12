import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from lab.sanitize import checksum, crc32c, frames, minimize, replacements, tbcd


class RedactionTests(unittest.TestCase):
    def test_crc_vector(self):
        self.assertEqual(crc32c(b"123456789"), 0xE3069283)

    def test_odd_checksum(self):
        self.assertEqual(checksum(bytes.fromhex("0001f203f4f5f6")), 0x2304)

    def test_tbcd(self):
        self.assertEqual(tbcd("12345"), bytes.fromhex("2143f5"))

    def test_alias(self):
        digit = "99970" + "0" * 9 + "1"
        fields = replacements(digit)
        self.assertEqual(fields["e212.imsi"], tbcd(digit))
        self.assertEqual(fields["nas-5gs.mm.suci.msin"], tbcd(digit[5:]))
        self.assertEqual(fields["ngap.SecurityKey"], bytes(32))
        self.assertEqual(fields["nas-5gs.5g_tmsi"], bytes.fromhex("00000001"))

    def test_multiline_scrub(self):
        with TemporaryDirectory() as tmp:
            log = Path(tmp) / "amf.log"
            log.write_text("SQN [123]\n[imsi-demo] Registration complete\ntest\n")
            minimize(log, {"demo": "99970" + "0" * 9 + "1"})
            self.assertEqual(
                log.read_text(), "\n[imsi-UE-001] Registration complete\n\n"
            )
            log.write_text("[imsi-demo] Registration complete AUTN\n")
            with self.assertRaises(ValueError):
                minimize(log, {"demo": "001"})

    def test_reject_foreign_data(self):
        with self.assertRaises(ValueError):
            list(frames(b"not-pcap"))
