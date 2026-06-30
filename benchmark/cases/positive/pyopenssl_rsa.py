# CRYPTOSCAN_EXPECT: RSA
from OpenSSL import crypto
k = crypto.PKey()
k.generate_key(crypto.TYPE_RSA, 2048)
