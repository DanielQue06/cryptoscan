# CRYPTOSCAN_EXPECT: DSA
from cryptography.hazmat.primitives.asymmetric import dsa
k = dsa.generate_private_key(key_size=2048)
