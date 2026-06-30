# CRYPTOSCAN_EXPECT: DSA
from OpenSSL import crypto
k = crypto.PKey()
k.generate_key(crypto.TYPE_DSA, 1024)
