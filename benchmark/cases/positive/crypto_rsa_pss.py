# CRYPTOSCAN_EXPECT: RSA
from cryptography.hazmat.primitives.asymmetric import padding
p = padding.PSS(mgf=None, salt_length=0)
