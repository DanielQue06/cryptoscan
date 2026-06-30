# CRYPTOSCAN_EXPECT: DH
from cryptography.hazmat.primitives.asymmetric import dh
p = dh.generate_parameters(generator=2, key_size=2048)
