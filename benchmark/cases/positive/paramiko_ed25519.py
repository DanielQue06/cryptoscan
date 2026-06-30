# CRYPTOSCAN_EXPECT: EdDSA
import paramiko
k = paramiko.Ed25519Key.from_private_key_file('id_ed25519')
