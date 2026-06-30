# CRYPTOSCAN_EXPECT: JWT-asymmetric
from jose import jwt
t = jwt.encode({}, key, algorithm='RS256')
