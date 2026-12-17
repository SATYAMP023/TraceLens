"""Generate fictional, self-signed PDF fixtures; never use this key in production."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

import pymupdf
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import signers


def main():
    directory = Path(__file__).resolve().parents[2] / "sample_files"
    directory.mkdir(parents=True, exist_ok=True)
    unsigned = directory / "signature_unsigned_test.pdf"
    signed = directory / "signature_signed_test.pdf"
    appended = directory / "signature_appended_test.pdf"
    changed = directory / "signature_changed_bytes_test.pdf"
    marker = b"TraceLensIntegrityMarkerA"
    with pymupdf.open() as doc:
        doc.new_page().insert_text((72, 72), "TraceLens fictional signature test")
        doc.set_metadata({"title": marker.decode("ascii"), "author": "TraceLens Test"})
        doc.save(str(unsigned))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TraceLens Synthetic Test Signer")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=True,
                                         key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False, crl_sign=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .sign(key, hashes.SHA256()))
    with TemporaryDirectory() as temp:
        key_path = Path(temp) / "test_key.pem"
        cert_path = Path(temp) / "test_cert.pem"
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        signer = signers.SimpleSigner.load(str(key_path), str(cert_path))
        if signer is None:
            raise RuntimeError("Unable to load synthetic signer")
        with unsigned.open("rb") as source, signed.open("wb") as output:
            signers.sign_pdf(IncrementalPdfFileWriter(source),
                signature_meta=signers.PdfSignatureMetadata(field_name="TraceLensTestSignature"),
                signer=signer, output=output)
    # Only the synthetic fixtures are modified. Original input remains unchanged.
    data = signed.read_bytes()
    original_data = unsigned.read_bytes()
    offset = original_data.find(marker)
    if offset < 0:
        raise RuntimeError("Metadata marker not found in the unsigned PDF")
    if not data.startswith(original_data):
        raise RuntimeError("Signing did not preserve the original PDF prefix")
    replacement = b"TraceLensIntegrityMarkerB"
    if len(replacement) != len(marker):
        raise RuntimeError("Replacement must preserve the PDF byte offsets")
    changed.write_bytes(
        data[:offset] + replacement + data[offset + len(marker):]
    )
    appended.write_bytes(data)
    with pymupdf.open(str(appended)) as doc:
        doc[0].insert_text((72, 130), "Content appended after signing")
        doc.saveIncr()
    for path in (unsigned, signed, changed, appended):
        print(path)
    print("Fictional self-signed certificate; not publicly trusted.")


if __name__ == "__main__":
    main()
