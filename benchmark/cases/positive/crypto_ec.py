# CRYPTOSCAN_EXPECT: ECDSA
from cryptography.hazmat.primitives.asymmetric import ec
k = ec.generate_private_key(ec.SECP256R1())
