import hashlib,struct
def argon2_simple(password,salt,iterations=3,memory_kb=64,hash_len=32):
    if isinstance(password,str): password=password.encode()
    if isinstance(salt,str): salt=salt.encode()
    blocks=memory_kb
    mem=[bytearray(1024) for _ in range(blocks)]
    h0=hashlib.blake2b(struct.pack('<I',32)+struct.pack('<I',iterations)+struct.pack('<I',memory_kb*1024)+
                        struct.pack('<I',1)+struct.pack('<I',0x13)+struct.pack('<I',hash_len)+
                        struct.pack('<I',len(password))+password+struct.pack('<I',len(salt))+salt,
                        digest_size=64).digest()
    for i in range(blocks):
        seed=hashlib.blake2b(h0+struct.pack('<II',0,i),digest_size=64).digest()
        mem[i][:64]=seed[:64]
        for j in range(64,1024,64):
            mem[i][j:j+64]=hashlib.blake2b(bytes(mem[i][j-64:j]),digest_size=64).digest()
    for t in range(1,iterations):
        for i in range(blocks):
            ref=int.from_bytes(mem[i][:4],'little')%blocks
            for j in range(1024):
                mem[i][j]^=mem[ref][j]
    final=bytes(mem[-1])
    return hashlib.blake2b(final,digest_size=hash_len).hexdigest()
if __name__=="__main__":
    h1=argon2_simple("password","salt123")
    h2=argon2_simple("password","salt123")
    h3=argon2_simple("password","salt456")
    assert h1==h2
    assert h1!=h3
    print(f"Argon2-lite: {h1[:32]}...")
    print("All tests passed!")
