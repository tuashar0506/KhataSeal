"""Operator-only CRL refresh preserving every existing revocation."""
import os

from khata.pki import PKI

PKI(os.environ["KHATA_STATE_DIR"], os.environ["KHATA_CA_PASSWORD"].encode()).renew_crl()
print("CRL renewed; existing revocations preserved.")
