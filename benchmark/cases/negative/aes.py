# CRYPTOSCAN_EXPECT: NONE
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
c = Cipher(algorithms.AES(key), modes.GCM(iv))
