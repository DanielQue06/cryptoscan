# CRYPTOSCAN_EXPECT: JWT-asymmetric
from authlib.jose import jwt
t = jwt.encode({'alg': 'ES256'}, payload, key)
