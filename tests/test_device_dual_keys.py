import tempfile
import unittest
from pathlib import Path

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA1
from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from click.testing import CliRunner

from pywidevine.cdm import Cdm
from pywidevine.device import Device, DeviceTypes
from pywidevine.license_protocol_pb2 import ClientIdentification, DrmCertificate, SignedDrmCertificate
from pywidevine.main import main


class DeviceDualKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sign_key = RSA.generate(2048)
        cls.decrypt_key = RSA.generate(2048)
        drm_certificate = DrmCertificate(system_id=123)
        signed_certificate = SignedDrmCertificate(drm_certificate=drm_certificate.SerializeToString())
        cls.client_id = ClientIdentification(
            token=signed_certificate.SerializeToString(),
            client_info=[
                {"name": "company_name", "value": "test"},
                {"name": "model_name", "value": "device"}
            ]
        ).SerializeToString()

    def test_v3_round_trip_uses_separate_keys_for_signing_and_decryption(self) -> None:
        device = Device(
            type_=DeviceTypes.CHROME,
            security_level=3,
            flags=None,
            private_key=self.sign_key.export_key(),
            decrypt_key=self.decrypt_key.export_key(),
            client_id=self.client_id
        )
        loaded = Device.loads(device.dumps())
        cdm = Cdm.from_device(loaded)

        message = b"session key"
        ciphertext = PKCS1_OAEP.new(self.decrypt_key.public_key()).encrypt(message)
        self.assertEqual(cdm._Cdm__decrypter.decrypt(ciphertext), message)

        signed_message = b"license request"
        signature = cdm._Cdm__signer.sign(SHA1.new(signed_message))
        pss.new(self.sign_key.public_key()).verify(SHA1.new(signed_message), signature)

    def test_v2_device_uses_its_single_key_for_both_roles(self) -> None:
        key_bytes = self.sign_key.export_key(format="DER")
        legacy_data = Device.Structures.v2.build({
            "type_": DeviceTypes.CHROME.value,
            "security_level": 3,
            "flags": None,
            "private_key_len": len(key_bytes),
            "private_key": key_bytes,
            "client_id_len": len(self.client_id),
            "client_id": self.client_id
        })

        loaded = Device.loads(legacy_data)
        self.assertEqual(loaded.decrypt_key.export_key(format="DER"), key_bytes)
        migrated = Device.migrate(legacy_data)
        self.assertEqual(Device.Structures.header.parse(migrated.dumps()).version, 3)

    def test_create_device_accepts_decrypt_key_option(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            sign_path = temp_path / "sign_key.pem"
            decrypt_path = temp_path / "decrypt_key.pem"
            client_id_path = temp_path / "client_id.bin"
            output_path = temp_path / "device.wvd"
            sign_path.write_bytes(self.sign_key.export_key())
            decrypt_path.write_bytes(self.decrypt_key.export_key())
            client_id_path.write_bytes(self.client_id)

            result = CliRunner().invoke(main, [
                "create-device", "-t", "chrome", "-l", "3",
                "-k", str(sign_path), "--decrypt-key", str(decrypt_path),
                "-c", str(client_id_path), "-o", str(output_path)
            ])

            self.assertEqual(result.exit_code, 0, result.output)
            device = Device.load(output_path)
            self.assertEqual(device.private_key.export_key(format="DER"), self.sign_key.export_key(format="DER"))
            self.assertEqual(device.decrypt_key.export_key(format="DER"), self.decrypt_key.export_key(format="DER"))


if __name__ == "__main__":
    unittest.main()
