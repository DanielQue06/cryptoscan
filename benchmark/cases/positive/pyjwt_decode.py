# CRYPTOSCAN_EXPECT: JWT-asymmetric
import jwt
d = jwt.decode(token, key, algorithms=['RS512'])
