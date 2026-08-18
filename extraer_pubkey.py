#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
extraer_pubkey.py  --  Saca la CLAVE PUBLICA de una direccion Ethereum a partir
de una transaccion de SALIDA suya (la firma revela la pubkey on-chain).

Sin dependencias: solo libreria estandar de Python. Lleva secp256k1 + keccak
propios, ya validados contra el vector de Hardhat.

USO:
  1) Edita la seccion CONFIG de abajo (RPC y TX_HASH).
  2) (opcional) Pon tu clave parcial para que calcule el rango de Kangaroo.
  3) python3 extraer_pubkey.py

Salida: pubkey (comprimida y sin comprimir) + archivo de entrada listo para
el Kangaroo de JeanLucPons.
"""
import json, urllib.request, sys

# ============================ CONFIG ============================
RPC_URL = "https://ethereum-rpc.publicnode.com"   # cualquier RPC de Ethereum
TX_HASH = "0x..."                                  # un hash de tx de SALIDA de tu direccion

# Clave parcial: 64 hex, con los 15 ultimos desconocidos (pon lo que sea ahi, p.ej. ceros).
# Si la dejas en None, el script solo saca la pubkey y no calcula el rango.
CLAVE_PARCIAL = None   # ej: "4222097884181c907eccac93494b5bf055c6acfb05f248c8000000000000000"
HEX_FALTANTES = 15     # cuantos hex finales faltan (define el tamano del intervalo)
# ===============================================================

P  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

# --------------------------- secp256k1 ---------------------------
def inv(a, m): return pow(a, m - 2, m)
def padd(Pp, Qp):
    if Pp is None: return Qp
    if Qp is None: return Pp
    x1, y1 = Pp; x2, y2 = Qp
    if x1 == x2 and (y1 + y2) % P == 0: return None
    m = (3*x1*x1) * inv(2*y1, P) % P if Pp == Qp else (y2 - y1) * inv(x2 - x1, P) % P
    x3 = (m*m - x1 - x2) % P; y3 = (m*(x1 - x3) - y1) % P
    return (x3, y3)
def pmul(k, Pp):
    R = None
    while k:
        if k & 1: R = padd(R, Pp)
        Pp = padd(Pp, Pp); k >>= 1
    return R

# ----------------------------- keccak256 -----------------------------
def keccak256(msg):
    RC = [0x0000000000000001,0x0000000000008082,0x800000000000808A,0x8000000080008000,
          0x000000000000808B,0x0000000080000001,0x8000000080008081,0x8000000000008009,
          0x000000000000008A,0x0000000000000088,0x0000000080008009,0x000000008000000A,
          0x000000008000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,
          0x8000000000008002,0x8000000000000080,0x000000000000800A,0x800000008000000A,
          0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
    r = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
    def rol(x, n): return ((x << n) | (x >> (64 - n))) & 0xFFFFFFFFFFFFFFFF
    rate = 136
    b = bytearray(msg); b += b'\x01'
    while len(b) % rate != 0: b.append(0)
    b[-1] |= 0x80
    st = [[0]*5 for _ in range(5)]
    for off in range(0, len(b), rate):
        blk = b[off:off+rate]
        for i in range(rate // 8):
            st[i % 5][i // 5] ^= int.from_bytes(blk[i*8:i*8+8], 'little')
        for rnd in range(24):
            C = [st[x][0]^st[x][1]^st[x][2]^st[x][3]^st[x][4] for x in range(5)]
            D = [C[(x-1)%5] ^ rol(C[(x+1)%5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5): st[x][y] ^= D[x]
            B = [[0]*5 for _ in range(5)]
            for x in range(5):
                for y in range(5): B[y][(2*x+3*y)%5] = rol(st[x][y], r[x][y])
            for x in range(5):
                for y in range(5): st[x][y] = B[x][y] ^ ((~B[(x+1)%5][y]) & B[(x+2)%5][y])
            st[0][0] ^= RC[rnd]
    out = bytearray()
    for i in range(4): out += int(st[i%5][i//5]).to_bytes(8, 'little')
    return bytes(out[:32])

# --------------------------- RLP minimo ---------------------------
def int_to_bytes(x):
    if x == 0: return b''
    return x.to_bytes((x.bit_length() + 7) // 8, 'big')
def rlp_bytes(b):
    if len(b) == 1 and b[0] < 0x80: return b
    if len(b) < 56: return bytes([0x80 + len(b)]) + b
    lb = int_to_bytes(len(b)); return bytes([0xB7 + len(lb)]) + lb + b
def rlp_list(items):
    payload = b''.join(items)
    if len(payload) < 56: return bytes([0xC0 + len(payload)]) + payload
    lb = int_to_bytes(len(payload)); return bytes([0xF7 + len(lb)]) + lb + payload

def H(x):  # hex-string -> int (tolera None / "0x")
    if x is None: return 0
    return int(x, 16)
def to_bytes_field(addr):
    if addr in (None, "0x", ""): return b''
    return bytes.fromhex(addr[2:])
def enc_access_list(al):
    items = []
    for e in (al or []):
        a = rlp_bytes(bytes.fromhex(e['address'][2:]))
        ks = rlp_list([rlp_bytes(bytes.fromhex(k[2:])) for k in e.get('storageKeys', [])])
        items.append(rlp_list([a, ks]))
    return rlp_list(items)

# --------------------------- JSON-RPC ---------------------------
def rpc(method, params):
    req = urllib.request.Request(
        RPC_URL,
        data=json.dumps({"jsonrpc":"2.0","id":1,"method":method,"params":params}).encode(),
        headers={"Content-Type":"application/json","User-Agent":"Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        out = json.loads(r.read())
    if "error" in out: raise RuntimeError(out["error"])
    return out["result"]

# ------------------- reconstruir hash de firma -------------------
def signing_hash_and_recid(tx):
    typ = H(tx.get("type", "0x0"))
    data = to_bytes_field(tx.get("input") or tx.get("data") or "0x")
    to   = to_bytes_field(tx.get("to"))
    if typ == 0:
        v = H(tx["v"])
        if v in (27, 28):                       # pre EIP-155
            payload = rlp_list([
                rlp_bytes(int_to_bytes(H(tx["nonce"]))),
                rlp_bytes(int_to_bytes(H(tx["gasPrice"]))),
                rlp_bytes(int_to_bytes(H(tx["gas"]))),
                rlp_bytes(to),
                rlp_bytes(int_to_bytes(H(tx["value"]))),
                rlp_bytes(data)])
            recid = v - 27
        else:                                   # EIP-155
            chain_id = (v - 35) // 2
            payload = rlp_list([
                rlp_bytes(int_to_bytes(H(tx["nonce"]))),
                rlp_bytes(int_to_bytes(H(tx["gasPrice"]))),
                rlp_bytes(int_to_bytes(H(tx["gas"]))),
                rlp_bytes(to),
                rlp_bytes(int_to_bytes(H(tx["value"]))),
                rlp_bytes(data),
                rlp_bytes(int_to_bytes(chain_id)),
                rlp_bytes(b''), rlp_bytes(b'')])
            recid = (v - 35) % 2
        return keccak256(payload), recid
    elif typ == 1:                              # EIP-2930
        payload = b'\x01' + rlp_list([
            rlp_bytes(int_to_bytes(H(tx["chainId"]))),
            rlp_bytes(int_to_bytes(H(tx["nonce"]))),
            rlp_bytes(int_to_bytes(H(tx["gasPrice"]))),
            rlp_bytes(int_to_bytes(H(tx["gas"]))),
            rlp_bytes(to),
            rlp_bytes(int_to_bytes(H(tx["value"]))),
            rlp_bytes(data),
            enc_access_list(tx.get("accessList"))])
        recid = H(tx.get("yParity", tx.get("v")))
        return keccak256(payload), recid
    elif typ == 2:                              # EIP-1559
        payload = b'\x02' + rlp_list([
            rlp_bytes(int_to_bytes(H(tx["chainId"]))),
            rlp_bytes(int_to_bytes(H(tx["nonce"]))),
            rlp_bytes(int_to_bytes(H(tx["maxPriorityFeePerGas"]))),
            rlp_bytes(int_to_bytes(H(tx["maxFeePerGas"]))),
            rlp_bytes(int_to_bytes(H(tx["gas"]))),
            rlp_bytes(to),
            rlp_bytes(int_to_bytes(H(tx["value"]))),
            rlp_bytes(data),
            enc_access_list(tx.get("accessList"))])
        recid = H(tx.get("yParity", tx.get("v")))
        return keccak256(payload), recid
    else:
        raise RuntimeError("Tipo de transaccion no soportado: %d" % typ)

def recover_pubkey(msg_hash, r, s, recid):
    z = int.from_bytes(msg_hash, 'big') % N
    x = r
    ysq = (pow(x, 3, P) + 7) % P
    y = pow(ysq, (P + 1) // 4, P)
    if (y & 1) != (recid & 1): y = P - y
    Rp = (x, y)
    rinv = inv(r, N)
    u1 = (-z * rinv) % N
    u2 = (s * rinv) % N
    return padd(pmul(u1, (Gx, Gy)), pmul(u2, Rp))

# ----------------------------- selftest -----------------------------
def selftest():
    priv = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
    Q = pmul(priv, (Gx, Gy))
    addr = keccak256(Q[0].to_bytes(32,'big') + Q[1].to_bytes(32,'big'))[-20:].hex()
    assert addr == "f39fd6e51aad88f6f4ce6ab8827279cfffb92266", "keccak/secp256k1 mal"
    z = int.from_bytes(keccak256(b"x"), 'big') % N
    k = 0x123456789abcdef0fedcba9876543210deadbeefcafebabe1122334455667788
    Rp = pmul(k, (Gx,Gy)); r = Rp[0] % N
    s = (inv(k,N) * (z + r*priv)) % N
    rec = recover_pubkey(keccak256(b"x"), r, s, Rp[1] & 1)
    assert rec == Q, "recuperacion mal"
    return True

# ------------------------------- main -------------------------------
def main():
    print("Auto-test del nucleo cripto...", end=" ")
    selftest(); print("OK")

    if TX_HASH.startswith("0x...") or len(TX_HASH) != 66:
        print("\nEdita TX_HASH en la CONFIG con un hash de tx de SALIDA de tu direccion.")
        return
    print("Consultando la transaccion %s ..." % TX_HASH)
    tx = rpc("eth_getTransactionByHash", [TX_HASH])
    if tx is None:
        print("No se encontro la transaccion (revisa el hash o el RPC)."); return
    sender = tx["from"].lower()
    print("Remitente (from): %s" % sender)

    msg_hash, recid = signing_hash_and_recid(tx)
    r = H(tx["r"]); s = H(tx["s"])
    Q = recover_pubkey(msg_hash, r, s, recid)
    if Q is None:
        print("No se pudo recuperar la pubkey."); return
    x, y = Q
    pub = x.to_bytes(32,'big') + y.to_bytes(32,'big')
    derived = "0x" + keccak256(pub)[-20:].hex()

    print("\n--- Resultado ---")
    print("Direccion derivada de la pubkey: %s" % derived)
    if derived == sender:
        print("OK  coincide con 'from'  ->  la pubkey es CORRECTA.")
    else:
        print("X   NO coincide. Esa tx no fue firmada por 'from' como se esperaba,")
        print("    o es un tipo no soportado. Prueba con OTRA tx de salida.")
        return

    comp = ("02" if (y % 2 == 0) else "03") + "%064x" % x
    uncomp = "04" + "%064x" % x + "%064x" % y
    print("\nClave publica (comprimida):   %s" % comp)
    print("Clave publica (sin comprimir): %s" % uncomp)

    # rango para Kangaroo
    if CLAVE_PARCIAL:
        pk = CLAVE_PARCIAL.lower().replace("0x","")
        if len(pk) != 64:
            print("\n(CLAVE_PARCIAL debe tener 64 hex; salto el rango.)"); return
        prefix = pk[:64 - HEX_FALTANTES]
        start = prefix + "0"*HEX_FALTANTES
        stop  = prefix + "f"*HEX_FALTANTES
        print("\n--- Rango para Kangaroo (faltan %d hex = %d bits) ---" % (HEX_FALTANTES, HEX_FALTANTES*4))
        print("inicio: %s" % start)
        print("fin:    %s" % stop)
        with open("kangaroo_in.txt","w") as f:
            f.write(start + "\n" + stop + "\n" + comp + "\n")
        print("Archivo 'kangaroo_in.txt' escrito (start / stop / pubkey).")
        print("Correr:  ./kangaroo -gpu kangaroo_in.txt")

    print("\nNOTA DE SEGURIDAD: cuando Kangaroo te de la clave privada en una GPU")
    print("alquilada, esa clave queda comprometida (el host tiene root). Mueve los")
    print("fondos desde una maquina de confianza a una wallet NUEVA en cuanto la tengas.")

if __name__ == "__main__":
    main()
