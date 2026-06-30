# CRYPTOSCAN_EXPECT: NONE
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
