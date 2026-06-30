# CRYPTOSCAN_EXPECT: NONE
import bcrypt
h = bcrypt.hashpw(pw, bcrypt.gensalt())
