import hashlib
def store(password):                                   # EXPECT crypto
    return hashlib.md5(password.encode()).hexdigest()
