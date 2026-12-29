#!/usr/bin/env python3
"""KKUET - segunda ronda: vectores y pruebas para los riesgos residuales de C1, C2, R1/R2.

Dependencias: cryptography (obligatoria), pynacl (opcional, segunda biblioteca Ed25519).
Uso: python3 kkuet_vectors_r2.py > kkuet_vectors_r2.json
"""
import hashlib, json, random, struct, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization as ser
from cryptography.exceptions import InvalidSignature, InvalidTag

RAW = dict(encoding=ser.Encoding.Raw, format=ser.PublicFormat.Raw)
hx = lambda b: b.hex()
H = lambda b: hashlib.sha256(b).digest()
OUT = {}

# ============================================================ 1. C1: AAD + ventana anti-replay
K_I2R = bytes.fromhex("c1cbb8402738c6866b9d0c89129a00c7fc69e9bd24e8425cc858e2bd04998cb1")  # Split() ronda 1
K_R2I = bytes.fromhex("9481efba48adbb979eca192f382aec02e21c625568149ec9d6d9438326a8710a")
def nonce(n): return b"\x00" * 4 + struct.pack("<Q", n)
def seal(key, sid, ctr, pt):
    hdr = struct.pack(">IQ", sid, ctr)
    return hdr + ChaCha20Poly1305(key).encrypt(nonce(ctr), pt, hdr)      # AAD = cabecera de 12 bytes
def open_(key, dg):
    if len(dg) < 28: raise ValueError("longitud")
    sid, ctr = struct.unpack(">IQ", dg[:12])
    return sid, ctr, ChaCha20Poly1305(key).decrypt(nonce(ctr), dg[12:], dg[:12])

W = 2048
class Window:
    """Ventana deslizante de W posiciones sobre mapa de bits circular (32 palabras de 64 bits)."""
    def __init__(self): self.max = None; self.bits = [0] * (W // 64)
    def _get(self, c): return (self.bits[(c % W) // 64] >> (c % 64)) & 1
    def _set(self, c, v):
        i, m = (c % W) // 64, 1 << (c % 64)
        self.bits[i] = (self.bits[i] | m) if v else (self.bits[i] & ~m)
    def check(self, c):                       # antes de descifrar
        if c >= 2**64 - 1: return "reservado"
        if self.max is None or c > self.max: return "ok"
        if self.max - c >= W: return "antiguo"
        return "duplicado" if self._get(c) else "ok"
    def update(self, c):                      # SOLO tras verificar el tag
        if self.max is None or c > self.max:
            if self.max is None or c - self.max >= W: self.bits = [0] * (W // 64)
            else:
                for x in range(self.max + 1, c): self._set(x, 0)
            self.max = c
        self._set(c, 1)

class Receiver:
    def __init__(self, key, sid): self.key, self.sid, self.w = key, sid, Window()
    def rx(self, dg):
        if len(dg) < 28: return "rechazado: longitud"
        sid, ctr = struct.unpack(">IQ", dg[:12])
        if sid != self.sid: return "rechazado: sesion desconocida"
        r = self.w.check(ctr)
        if r != "ok": return "rechazado: " + r
        try: open_(self.key, dg)
        except InvalidTag: return "rechazado: tag"
        self.w.update(ctr); return "aceptado"

SID = 0x11223344
d0 = seal(K_I2R, SID, 0, b"KKUET datagram 0")
d5 = seal(K_I2R, SID, 5, b"KKUET datagram 5")
c1 = dict(aad="cabecera de 12 bytes: Receiver_Session_ID (4, BE) || Counter (8, BE)",
          dgram_ctr0=hx(d0), dgram_ctr5=hx(d5))
neg = {}
def tryopen(key, dg):
    try: open_(key, dg); return "ACEPTADO"
    except InvalidTag: return "rechazado: tag"
    except ValueError as e: return "rechazado: %s" % e
neg["positivo ctr0"] = tryopen(K_I2R, d0)
b = bytearray(d0); b[3] ^= 1; neg["Session_ID alterado (0x11223345)"] = tryopen(K_I2R, bytes(b))
b = bytearray(d0); b[11] ^= 1; neg["Counter alterado (0 -> 1)"] = tryopen(K_I2R, bytes(b))
v1 = struct.pack(">IQ", SID, 0) + ChaCha20Poly1305(K_I2R).encrypt(nonce(0), b"KKUET datagram 0", b"")
neg["datagrama formato ronda 1 (AAD vacio)"] = tryopen(K_I2R, v1)
neg["clave de la direccion contraria"] = tryopen(K_R2I, d0)
b = bytearray(d0); b[-1] ^= 1; neg["tag alterado"] = tryopen(K_I2R, bytes(b))
neg["datagrama de 27 bytes"] = tryopen(K_I2R, d0[:27])
c1["aead"] = neg

R = Receiver(K_I2R, SID); seq = []
def step(name, ctr, dg=None):
    seq.append(dict(caso=name, counter=ctr, resultado=R.rx(dg if dg is not None else seal(K_I2R, SID, ctr, b"x")), max=R.w.max))
step("primer datagrama", 0)
step("duplicado del primero", 0)
step("en orden", 1)
step("salto adelante", 5)
step("desordenado dentro de ventana", 3)
step("duplicado del desordenado", 3)
step("salto a 3000 (limpia la ventana)", 3000)
step("limite inferior de ventana: max-2047", 953)
step("fuera de ventana: max-2048", 952)
step("muy antiguo", 2)
forged = struct.pack(">IQ", SID, 10**9) + b"\x00" * 32
step("falsificado con contador alto (no debe mover la ventana)", 10**9, forged)
step("sigue aceptando tras el falsificado", 3001)
step("otra Session_ID", 3002, seal(K_I2R, 0x99999999, 3002, b"x"))
step("contador reservado 2^64-1", 2**64 - 1)
step("avance exactamente de 2048", 3001 + 2048)
step("el anterior max queda fuera", 3001)
step("avance de 2047 y relleno hacia atras", 5049 + 2047)
step("hueco aun valido en ventana", 5050)
c1["secuencia_ventana"] = seq
# contraste aleatorio contra un modelo de conjunto
rng = random.Random(20261229); w = Window(); acc = set(); mx = None; mism = 0; n_ops = 300000; n_acc = 0
head = 0
for _ in range(n_ops):
    r = rng.random()
    if r < 0.02: head += rng.randrange(1, 6000)
    c = max(0, head + rng.randrange(-3000, 40)); head = max(head, c) if r < 0.6 else head
    exp = "ok" if (mx is None or c > mx or (mx - c < W and c not in acc)) else "x"
    got = "ok" if w.check(c) == "ok" else "x"
    if exp != got: mism += 1
    if got == "ok": w.update(c); acc.add(c); mx = c if mx is None else max(mx, c); n_acc += 1
c1["contraste_aleatorio"] = dict(semilla=20261229, operaciones=n_ops, aceptados=n_acc, discrepancias=mism)
OUT["1_C1"] = c1

# ============================================================ Ed25519 de referencia (Python puro, RFC 8032)
p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, -1, p) % p
SQRT_M1 = pow(2, (p - 1) // 4, p)
def padd(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % p; B = (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C = 2 * P[3] * Q[3] * d % p; D = 2 * P[2] * Q[2] % p
    E, F, G, Hh = B - A, D - C, D + C, B + A
    return (E * F % p, G * Hh % p, F * G % p, E * Hh % p)
def pmul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1: Q = padd(Q, P)
        P = padd(P, P); s >>= 1
    return Q
def peq(P, Q): return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0
def pneg(P): return ((-P[0]) % p, P[1], P[2], (-P[3]) % p)
IDENT = (0, 1, 1, 0)
def recover_x(y, sign):
    x2 = (y * y - 1) * pow(d * y * y + 1, -1, p) % p
    if x2 == 0: return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0: x = x * SQRT_M1 % p
    if (x * x - x2) % p != 0: return None
    if (x & 1) != sign: x = p - x
    return x
def enc(P):
    zi = pow(P[2], -1, p); x, y = P[0] * zi % p, P[1] * zi % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")
def dec_strict(b):
    if len(b) != 32: return None
    y = int.from_bytes(b, "little"); sign = y >> 255; y &= (1 << 255) - 1
    if y >= p: return None                           # codificacion no canonica
    x = recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % p)
GY = 4 * pow(5, -1, p) % p; Bp = (recover_x(GY, 0), GY, 1, recover_x(GY, 0) * GY % p)
def h512(*a): return int.from_bytes(hashlib.sha512(b"".join(a)).digest(), "little")

def kkuet_verify(pk, msg, sig):
    """Verificacion estricta KKUET. Devuelve 'OK' o el motivo del rechazo."""
    if len(pk) != 32 or len(sig) != 64: return "V1 longitud"
    S = int.from_bytes(sig[32:], "little")
    if S >= L: return "V2 S >= L"
    A = dec_strict(pk)
    if A is None: return "V3 A: codificacion invalida o no canonica"
    if peq(pmul(8, A), IDENT): return "V3 A: orden pequeno"
    if not peq(pmul(L, A), IDENT): return "V3 A: componente de torsion"
    Rp = dec_strict(sig[:32])
    if Rp is None: return "V4 R: codificacion invalida o no canonica"
    if peq(pmul(8, Rp), IDENT): return "V4 R: orden pequeno"
    k = h512(sig[:32], pk, msg) % L
    if enc(padd(pmul(S, Bp), pneg(pmul(k, A)))) != sig[:32]: return "V5 ecuacion (sin cofactor)"
    return "OK"

def lib_openssl(pk, msg, sig):
    try: Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg); return "ACEPTA"
    except InvalidSignature: return "rechaza"
    except Exception as e: return "rechaza (%s)" % type(e).__name__
try:
    import nacl.signing, nacl.exceptions, nacl
    def lib_sodium(pk, msg, sig):
        try: nacl.signing.VerifyKey(pk).verify(msg, sig); return "ACEPTA"
        except nacl.exceptions.BadSignatureError: return "rechaza"
        except Exception as e: return "rechaza (%s)" % type(e).__name__
    SODIUM = "PyNaCl %s (libsodium incluida)" % nacl.__version__
except Exception:
    lib_sodium = lambda *a: "NO EJECUTADO"; SODIUM = "no disponible"

# material para fabricar vectores
seed = bytes([0xE5]) * 32
hseed = hashlib.sha512(seed).digest()
a = int.from_bytes(hseed[:32], "little"); a &= (1 << 254) - 8; a |= 1 << 254
A_pt = pmul(a, Bp); A_b = enc(A_pt)
assert A_b == Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(**RAW)
rngE = random.Random(8032)
def find_T8():
    while True:
        y = rngE.randrange(2, p); x = recover_x(y, 0)
        if x is None: continue
        T = pmul(L, (x, y, 1, x * y % p))
        if not peq(pmul(4, T), IDENT): return T
T8 = find_T8()
ID_B = enc(IDENT)                                    # 0100..00
ID_NONCANON = int.to_bytes(p + 1, 32, "little")      # y = p+1 == 1
NEG_ZERO = b"\x01" + b"\x00" * 30 + b"\x80"          # x = 0 con bit de signo
y_bad = next(y for y in range(2, 100) if recover_x(y, 0) is None)
OFF_CURVE = int.to_bytes(y_bad, 32, "little")
MSG = b"KKUET Ed25519 negative vector"
def s_bytes(S): return int.to_bytes(S, 32, "little")
vec = []
def add(name, pk, msg, sig, espera):
    vec.append(dict(caso=name, pk=hx(pk), msg=hx(msg), sig=hx(sig), esperado_KKUET=espera,
                    KKUET_ref=kkuet_verify(pk, msg, sig), OpenSSL=lib_openssl(pk, msg, sig), libsodium=lib_sodium(pk, msg, sig)))
good = Ed25519PrivateKey.from_private_bytes(seed).sign(MSG)
add("P0 firma valida", A_b, MSG, good, "OK")
add("N1 mensaje alterado", A_b, MSG + b"!", good, "rechazo")
Sg = int.from_bytes(good[32:], "little")
add("N2 S no canonico: S + L", A_b, MSG, good[:32] + s_bytes(Sg + L), "rechazo")
add("N3 S = L sobre firma valida (S fuera de rango)", A_b, MSG, good[:32] + s_bytes(L), "rechazo")
r = 0x1234567890ABCDEF1234567890ABCDEF % L; Rb = enc(pmul(r, Bp))
add("N4 A = identidad (orden 1), R = rB, S = r", ID_B, MSG, Rb + s_bytes(r), "rechazo")
T8_b = enc(T8); ctr = 0
while h512(Rb, T8_b, MSG + bytes([ctr])) % L % 8 != 0: ctr += 1
add("N5 A de orden 8, mensaje buscado con k = 0 mod 8", T8_b, MSG + bytes([ctr]), Rb + s_bytes(r), "rechazo")
k = h512(ID_B, A_b, MSG) % L
add("N6 R = identidad, firmante legitimo (S = k*a)", A_b, MSG, ID_B + s_bytes(k * a % L), "rechazo")
add("N7 A = identidad en codificacion no canonica (y = p+1)", ID_NONCANON, MSG, Rb + s_bytes(r), "rechazo")
k = h512(ID_NONCANON, A_b, MSG) % L
add("N8 R = identidad no canonica (y = p+1), firmante legitimo", A_b, MSG, ID_NONCANON + s_bytes(k * a % L), "rechazo")
add("N9 A = 'cero negativo' (x = 0 con bit de signo)", NEG_ZERO, MSG, Rb + s_bytes(r), "rechazo")
add("N10 A fuera de la curva (y = %d)" % y_bad, OFF_CURVE, MSG, good, "rechazo")
add("N11 R fuera de la curva", A_b, MSG, OFF_CURVE + good[32:], "rechazo")
add("N12 firma de 63 bytes", A_b, MSG, good[:63], "rechazo")
add("N13 firma de 65 bytes", A_b, MSG, good + b"\x00", "rechazo")
add("N14 clave publica de 31 bytes", A_b[:31], MSG, good, "rechazo")
Amix = padd(A_pt, T8); Amix_b = enc(Amix)
def sign_mixA(want_zero):
    c = 0
    while True:
        m = MSG + bytes([c]); k = h512(Rb, Amix_b, m) % L
        if (k % 8 == 0) == want_zero: return m, Rb + s_bytes((r + k * a) % L)
        c += 1
m, sg = sign_mixA(False); add("N15 A de orden mixto (A + T8), k != 0 mod 8: valida solo con cofactor", Amix_b, m, sg, "rechazo")
m, sg = sign_mixA(True);  add("N16 A de orden mixto (A + T8), k = 0 mod 8: valida tambien sin cofactor", Amix_b, m, sg, "rechazo")
Rmix_b = enc(padd(pmul(r, Bp), T8)); k = h512(Rmix_b, A_b, MSG) % L
add("N17 R de orden mixto (rB + T8): valida solo con cofactor", A_b, MSG, Rmix_b + s_bytes((r + k * a) % L), "rechazo")
ok_ref = all((v["KKUET_ref"] == "OK") == (v["esperado_KKUET"] == "OK") for v in vec)
OUT["4_Ed25519"] = dict(bibliotecas=dict(OpenSSL="cryptography (backend OpenSSL)", libsodium=SODIUM),
                        referencia_KKUET_cumple_lo_esperado=ok_ref, vectores=vec)

# ============================================================ 2. C2 v2: adyacencia (Link_Session_ID)
DST_SIG = b"KKUET-ROUTE-v2".ljust(16, b"\x00"); DST_HASH = b"KKUET-RBH-v2".ljust(16, b"\x00")
DST_LSID = b"KKUET-LSID-v1".ljust(16, b"\x00")
INF = 0xFFFF
def sat(x, y): return INF if (x == INF or y == INF or x + y >= INF) else x + y
class Node:
    def __init__(s, name, v):
        s.name = name; s.seedb = bytes([v]) * 32; s.sk = Ed25519PrivateKey.from_private_bytes(s.seedb)
        s.pk = s.sk.public_key().public_bytes(**RAW); s.id = hashlib.sha3_256(s.pk).digest()
NA, NB, NC, NM, NX, NY = (Node(n, v) for n, v in (("A", 0xA1), ("B", 0xB2), ("C", 0xC3), ("M", 0xD4), ("X", 0xE6), ("Y", 0xF7)))
KEYS = {n.id: n.pk for n in (NA, NB, NC, NM, NX, NY)}
def lsid(label):   # el transcript real del handshake de enlace es de KKUET 3.3.3; aqui es un marcador
    return H(DST_LSID + H(label))[:16]
def body(signer, nxt, ls, oc, ic, cum): return signer + nxt + ls + struct.pack(">HHH", oc, ic, cum)
def sig_input(t, e, s, i, ph, b): return DST_SIG + t + struct.pack(">QHB", e, s, i) + ph + b
def append(node, upd, nxt, ls, oc, ic):
    t, e, s, bl = upd; ph = b"\x00" * 32; cum = 0
    for i, (b_, sg_) in enumerate(bl): ph = H(DST_HASH + sig_input(t, e, s, i, ph, b_) + sg_)
    if bl:
        pin, pcum = struct.unpack(">H", bl[-1][0][82:84])[0], struct.unpack(">H", bl[-1][0][84:86])[0]
        cum = sat(pcum, max(pin, oc))
    b_ = body(node.id, nxt, ls, oc, ic, cum); si = sig_input(t, e, s, len(bl), ph, b_)
    return (t, e, s, bl + [(b_, node.sk.sign(si))]), si, ph
def encode(u): return u[0] + struct.pack(">QHBB", u[1], u[2], len(u[3]), 0) + b"".join(x + y for x, y in u[3])
def verify(wire, me, neigh, my_lsid, my_out):
    if len(wire) < 44: return "R1 longitud"
    t = wire[:32]; e, s, cnt, fl = struct.unpack(">QHBB", wire[32:44])
    if fl or not 1 <= cnt <= 32 or len(wire) != 44 + 150 * cnt: return "R1 longitud/cabecera"
    if s == 0: return "R2 seqno reservado"
    ph = b"\x00" * 32; seen = set(); prev = None
    for i in range(cnt):
        blk = wire[44 + 150 * i: 194 + 150 * i]; b_, sg = blk[:86], blk[86:]
        signer, nxt, ls = b_[:32], b_[32:64], b_[64:80]; oc, ic, cum = struct.unpack(">HHH", b_[80:86])
        if i == 0:
            if signer != t or oc != 0 or cum != 0: return "R3 bloque origen"
        else:
            if signer != prev["next"]: return "R4 Signer[i] != Next[i-1]"
            if not 1 <= oc <= INF: return "R6 coste"
            if cum != sat(prev["cum"], max(prev["in"], oc)): return "R7 acumulado"
        if not 1 <= ic <= INF: return "R6 coste"
        if signer in seen or signer == me: return "R5 ciclo"
        seen.add(signer)
        if signer not in KEYS: return "R8 clave desconocida"
        si = sig_input(t, e, s, i, ph, b_)
        if kkuet_verify(KEYS[signer], si, sg) != "OK": return "R9 firma bloque %d" % i
        ph = H(DST_HASH + si + sg); prev = {"next": nxt, "in": ic, "cum": cum, "ls": ls, "signer": signer}
    if prev["next"] != me: return "R10 Next final != yo"
    if prev["signer"] != neigh: return "R11 ultimo firmante != vecino"
    if prev["ls"] != my_lsid: return "R12 Link_Session_ID != sesion de enlace actual"
    return "OK metrica=%d" % sat(prev["cum"], max(prev["in"], my_out))
EPOCH, SEQ = 7, 0x0102
L_AB, L_BC, L_BC_old = lsid(b"link A-B session 1"), lsid(b"link B-C session 2"), lsid(b"link B-C session 1")
u0, si0, ph0 = append(NA, (NA.id, EPOCH, SEQ, []), NB.id, L_AB, 0, 200)
u1, si1, ph1 = append(NB, u0, NC.id, L_BC, 200, 400)
T = {}
T["01 B verifica A->B"] = verify(encode(u0), NB.id, NA.id, L_AB, 200)
T["02 C verifica B->C"] = verify(encode(u1), NC.id, NB.id, L_BC, 401)
u1o, _, _ = append(NB, u0, NC.id, L_BC_old, 200, 400)
T["03 bloque de B ligado a una sesion de enlace anterior"] = verify(encode(u1o), NC.id, NB.id, L_BC, 401)
um, _, _ = append(NM, u0, NC.id, lsid(b"link M-C"), 1, 1)
T["04 nodo remoto M (certificado valido) extiende el bloque de A dirigido a B"] = verify(encode(um), NC.id, NM.id, lsid(b"link M-C"), 1)
# colusion: X e Y no son vecinos fisicos pero firman como si lo fueran (tunel entre ambos)
L_XY, L_YC = lsid(b"fake link X-Y over tunnel"), lsid(b"link Y-C session 1")
ux, _, _ = append(NX, (NX.id, EPOCH, SEQ, []), NY.id, L_XY, 0, 1)
uy, _, _ = append(NY, ux, NC.id, L_YC, 1, 100)
T["05 COLUSION: X e Y declaran un enlace inexistente con coste 1"] = verify(encode(uy), NC.id, NY.id, L_YC, 100)
# rele externo sin claves entre A y B honestos: la cadena es identica a la del caso 01
T["06 rele externo sin claves entre A y B (misma cadena que 01)"] = verify(encode(u0), NB.id, NA.id, L_AB, 200)
OUT["2_C2_adyacencia"] = dict(
    nota_lsid="Link_Session_ID = SHA-256('KKUET-LSID-v1'||0x000000 || transcript_hash_enlace)[0:16]; en estos vectores transcript_hash = SHA-256(etiqueta ASCII)",
    lsid_AB=hx(L_AB), lsid_BC=hx(L_BC), switch_ids={n.name: hx(n.id) for n in (NA, NB, NC, NM, NX, NY)},
    bloque0=dict(sig_input=hx(si0), firma=hx(u0[3][0][1])), bloque1=dict(prev_block_hash=hx(ph1), sig_input=hx(si1), firma=hx(u1[3][1][1])),
    wire_A_a_B=hx(encode(u0)), wire_B_a_C=hx(encode(u1)), len_bloque=150, len_sig_input=len(si0), pruebas=T)

# ============================================================ 3. C2: frescura
T_REFRESH, T_VALID, SEQ_MAX = 60, 180, 65535
def next_seq(epoch, seq): return (epoch + 1, 1) if seq >= SEQ_MAX else (epoch, seq + 1)
class Fresh:
    def __init__(s): s.t = {}
    def check(s, target, epoch, seq, now):
        st = s.t.get(target)
        if st is None: s.t[target] = [epoch, seq, now]; return "aceptado: primer anuncio"
        if epoch < st[0]: return "rechazado: epoca antigua"
        if epoch > st[0]: s.t[target] = [epoch, seq, now]; return "aceptado: epoca nueva"
        if seq > st[1]: s.t[target] = [epoch, seq, now]; return "aceptado: secuencia nueva"
        if seq < st[1]: return "rechazado: secuencia antigua"
        if now - st[2] > T_VALID: return "rechazado: caducado"
        return "aceptado: misma secuencia en plazo"
F = Fresh(); fr = []
def fs(name, e, s, now, obj=None):
    fr.append(dict(caso=name, epoca=e, seq=s, t=now, resultado=(obj or F).check("A", e, s, now)))
fs("primer anuncio", 7, 100, 0)
fs("misma secuencia, bloque antiguo con metrica favorable, t=50 (RIESGO ABIERTO)", 7, 100, 50)
fs("origen refresca: seq 101", 7, 101, 60)
fs("anuncio antiguo seq 100 tras ver 101", 7, 100, 61)
fs("seq 101 en el limite exacto t=60+180", 7, 101, 240)
fs("seq 101 un segundo despues del limite", 7, 101, 241)
fs("particion: sin secuencias nuevas, seq 101 a t=1000", 7, 101, 1000)
fs("fin de particion: llega seq 115", 7, 115, 1001)
fs("reinicio del origen: epoca 8, seq 1", 8, 1, 1100)
fs("repeticion de anuncio de la epoca 7 con seq alta", 7, 65000, 1101)
fs("seq 65535 de la epoca 8", 8, 65535, 1200)
fs("agotamiento: epoca 9, seq 1", 9, 1, 1260)
F2 = Fresh()
fs("RECEPTOR REINICIADO (sin estado): acepta anuncio antiguo de la epoca 7 (RIESGO ABIERTO)", 7, 65000, 0, F2)
fs("...hasta que un vecino honesto le entrega la epoca 9", 9, 1, 5, F2)
fs("...y entonces la epoca 7 queda rechazada", 7, 65000, 6, F2)
OUT["3_C2_frescura"] = dict(T_REFRESH_s=T_REFRESH, T_VALID_s=T_VALID, T_MIN_INCREMENTO_s=15,
    next_seq=[dict(antes=[e, s], despues=list(next_seq(e, s))) for e, s in ((7, 1), (7, 65534), (7, 65535))],
    duracion_epoca_dias=dict(refresco_normal=round(SEQ_MAX * T_REFRESH / 86400, 2), peor_caso_forzado=round(SEQ_MAX * 15 / 86400, 2)),
    secuencia=fr)

# ============================================================ 5. R1/R2: sondas, informes, latencia
PW = 256
def probe_run(rng, n_windows, loss, liar):
    lost = 0; invalid = 0
    for _ in range(n_windows):
        nonces = [rng.getrandbits(64) for _ in range(PW)]
        got = [rng.random() >= loss for _ in range(PW)]
        x_true = 0
        for n_, g in zip(nonces, got):
            if g: x_true ^= n_
        if liar: bitmap = [True] * PW; x_claim = x_true            # afirma haberlo recibido todo
        else: bitmap = got; x_claim = x_true
        x_exp = 0
        for n_, g in zip(nonces, bitmap):
            if g: x_exp ^= n_
        if x_exp != x_claim: invalid += 1; lost += PW             # acuse invalido: toda la ventana perdida
        else: lost += PW - sum(bitmap)
    return lost, invalid
def probe_penalty(lost, total):
    if lost * 100 >= total: return 200
    if lost * 1000 >= total: return 50
    return 0
rngP = random.Random(5); pr = []
for name, loss, liar in (("receptor honesto, sin perdidas", 0.0, False), ("receptor honesto, 0,5 % de perdidas", 0.005, False),
                         ("receptor honesto, 2 % de perdidas", 0.02, False),
                         ("receptor con 2 % de perdidas que declara haberlo recibido todo", 0.02, True),
                         ("receptor sin perdidas que 'miente' declarando todo recibido (es verdad)", 0.0, True)):
    lost, inv = probe_run(rngP, 16, loss, liar); tot = 16 * PW
    pr.append(dict(caso=name, sondas=tot, contadas_perdidas=lost, acuses_invalidos=inv, penalizacion_sonda=probe_penalty(lost, tot)))
def cost(n, rtt_us, pen, rev=1): return INF if (n == 0 or rev == 0) else min(65534, 800 // n + rtt_us // 1000 + pen)
def rtt_used(samples): return min(samples[-8:])
lat = [dict(caso=n, muestras_us=s, RTT_us=rtt_used(s)) for n, s in (
    ("enlace estable", [40, 41, 40, 42, 40, 41, 40, 40]),
    ("una muestra retrasada por el vecino", [40, 41, 9000, 42, 40, 41, 40, 40]),
    ("el vecino retrasa todas las respuestas 5 ms", [5040, 5041, 5040, 5042, 5040, 5041, 5040, 5040]),
    ("el vecino declara 10 ms de tiempo de respuesta (campo ignorado)", [40, 41, 40, 42, 40, 41, 40, 40]))]
BASE, TOL = 40, 2
base = [dict(caso=n, RTT_us=v, alarma=abs(v - BASE) > TOL) for n, v in (("igual a la puesta en servicio", 40), ("dentro de tolerancia", 42), ("rele o desvio que anade 300 m", 43), ("ruta desviada 20 km", 240))]
def lanes_check(my_tx, peer_rx_locked): return dict(utiles=bin(my_tx & peer_rx_locked).count("1"), inverosimil=hex(peer_rx_locked & ~my_tx))
OUT["5_R1R2"] = dict(sondas=pr,
    coste_vista_emisor=[dict(caso="8 fibras, RTT 40 us, receptor declara penalizacion 0, sonda mide 2 %", sin_sonda=cost(8, 40, 0), con_sonda=cost(8, 40, max(0, 200)))],
    latencia=lat, linea_base=dict(RTT_puesta_en_servicio_us=BASE, tolerancia_us=TOL, casos=base),
    verosimilitud=[dict(caso="vecino declara RX en fibras que no transmito", **lanes_check(0x0F, 0xFF)),
                   dict(caso="coherente", **lanes_check(0xFF, 0x3F))])
json.dump(OUT, sys.stdout, indent=1, ensure_ascii=False)
