#!/usr/bin/env python3
"""KKUET 3.3.3 - vectores reproducibles para C1 (Noise IK), C2 (cadena de rutas) y R1/R2 (coste).

Dependencias: cryptography (obligatoria), noiseprotocol (opcional, contraste independiente de C1).
Uso: python3 kkuet_vectors.py > kkuet_vectors.json
"""
import hashlib, hmac, json, struct, sys
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization as ser
from cryptography.exceptions import InvalidSignature, InvalidTag

RAW = dict(encoding=ser.Encoding.Raw, format=ser.PublicFormat.Raw)
hx = lambda b: b.hex()
OUT = {}

# ---------------------------------------------------------------- C1: Noise IK
NAME = b"Noise_IK_25519_ChaChaPoly_SHA256"
PROLOGUE = b"KKUET-E2E-v1"

def H(b): return hashlib.sha256(b).digest()
def HMAC(k, d): return hmac.new(k, d, hashlib.sha256).digest()
def HKDF(ck, ikm, n):
    t = HMAC(ck, ikm); o1 = HMAC(t, b"\x01"); o2 = HMAC(t, o1 + b"\x02")
    if n == 2: return o1, o2
    return o1, o2, HMAC(t, o2 + b"\x03")
def nonce(n): return b"\x00" * 4 + struct.pack("<Q", n)
def pub(priv): return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(**RAW)
def dh(priv, pubk):
    out = X25519PrivateKey.from_private_bytes(priv).exchange(X25519PublicKey.from_public_bytes(pubk))
    assert out != b"\x00" * 32
    return out

class Sym:
    def __init__(self):
        assert len(NAME) <= 32
        self.h = NAME.ljust(32, b"\x00"); self.ck = self.h; self.k = None; self.n = 0
    def mix_hash(self, d): self.h = H(self.h + d)
    def mix_key(self, ikm): self.ck, self.k = HKDF(self.ck, ikm, 2); self.n = 0
    def enc(self, pt):
        if self.k is None: ct = pt
        else: ct = ChaCha20Poly1305(self.k).encrypt(nonce(self.n), pt, self.h); self.n += 1
        self.mix_hash(ct); return ct
    def dec(self, ct):
        if self.k is None: pt = ct
        else: pt = ChaCha20Poly1305(self.k).decrypt(nonce(self.n), ct, self.h); self.n += 1
        self.mix_hash(ct); return pt

s_i = bytes(range(0x00, 0x20)); e_i = bytes(range(0x20, 0x40))
s_r = bytes(range(0x40, 0x60)); e_r = bytes(range(0x60, 0x80))
P1 = b""  # payload msg1: vacio (repetible, sin forward secrecy)
P2 = b""  # payload msg2: vacio en el vector

# Iniciador
I = Sym(); I.mix_hash(PROLOGUE); I.mix_hash(pub(s_r))
m1 = pub(e_i); I.mix_hash(pub(e_i))
I.mix_key(dh(e_i, pub(s_r)))                 # es
m1 += I.enc(pub(s_i))                        # s
I.mix_key(dh(s_i, pub(s_r)))                 # ss
m1 += I.enc(P1)
# Respondedor
R = Sym(); R.mix_hash(PROLOGUE); R.mix_hash(pub(s_r))
re = m1[:32]; R.mix_hash(re)
R.mix_key(dh(s_r, re))
rs_i = R.dec(m1[32:80]); assert rs_i == pub(s_i)
R.mix_key(dh(s_r, rs_i))
assert R.dec(m1[80:]) == P1
m2 = pub(e_r); R.mix_hash(pub(e_r))
R.mix_key(dh(e_r, re))                       # ee
R.mix_key(dh(e_r, rs_i))                     # se
m2 += R.enc(P2)
# Iniciador lee msg2
I.mix_hash(m2[:32]); I.mix_key(dh(e_i, m2[:32])); I.mix_key(dh(s_i, m2[:32]))
assert I.dec(m2[32:]) == P2
assert I.h == R.h and I.ck == R.ck
k_i2r, k_r2i = HKDF(I.ck, b"", 2)            # Split() de Noise
_, _, ems = HKDF(I.ck, b"", 3)               # EXTENSION KKUET (K-EXPORT)
assert HKDF(I.ck, b"", 3)[:2] == (k_i2r, k_r2i)
def hkdf_expand(prk, info, L=32):            # RFC 5869 Expand, L<=32
    return HMAC(prk, info + b"\x01")[:L]
exp_example = hkdf_expand(ems, b"KKUET-EXPORT-v1" + b"\x00" + b"telemetry" + I.h)

def dgram(key, sid, ctr, pt):
    return struct.pack(">IQ", sid, ctr) + ChaCha20Poly1305(key).encrypt(nonce(ctr), pt, b"")
d0 = dgram(k_i2r, 0x11223344, 0, b"KKUET datagram 0")
d5 = dgram(k_i2r, 0x11223344, 5, b"KKUET datagram 5")
d_r = dgram(k_r2i, 0x55667788, 0, b"KKUET reply 0")
# negativos
neg = {}
try: ChaCha20Poly1305(k_i2r).decrypt(nonce(1), d0[12:], b""); neg["contador_alterado"] = "ACEPTADO (ERROR)"
except InvalidTag: neg["contador_alterado"] = "rechazado"
try: ChaCha20Poly1305(k_r2i).decrypt(nonce(0), d0[12:], b""); neg["clave_direccion_contraria"] = "ACEPTADO (ERROR)"
except InvalidTag: neg["clave_direccion_contraria"] = "rechazado"
bad_k = HKDF(I.h, b"", 2)[0]  # lo que haria 3.3.3: derivar de h
neg["clave_derivada_de_h_coincide_con_Split"] = (bad_k == k_i2r)

c1 = dict(protocol=NAME.decode(), prologue_ascii=PROLOGUE.decode(),
          init_static_priv=hx(s_i), init_static_pub=hx(pub(s_i)), init_eph_priv=hx(e_i), init_eph_pub=hx(pub(e_i)),
          resp_static_priv=hx(s_r), resp_static_pub=hx(pub(s_r)), resp_eph_priv=hx(e_r), resp_eph_pub=hx(pub(e_r)),
          msg1=hx(m1), msg2=hx(m2), h_final=hx(I.h), ck_final=hx(I.ck),
          k_i2r=hx(k_i2r), k_r2i=hx(k_r2i), ems_ext=hx(ems), export_example_ext=hx(exp_example),
          dgram_i2r_ctr0=hx(d0), dgram_i2r_ctr5=hx(d5), dgram_r2i_ctr0=hx(d_r), negativos=neg)

# contraste con implementacion independiente del framework (noiseprotocol)
try:
    from noise.connection import NoiseConnection, Keypair
    def mk(init):
        c = NoiseConnection.from_name(NAME)
        (c.set_as_initiator if init else c.set_as_responder)()
        c.set_prologue(PROLOGUE)
        c.set_keypair_from_private_bytes(Keypair.STATIC, s_i if init else s_r)
        c.set_keypair_from_private_bytes(Keypair.EPHEMERAL, e_i if init else e_r)
        if init: c.set_keypair_from_public_bytes(Keypair.REMOTE_STATIC, pub(s_r))
        c.start_handshake(); return c
    ci, cr = mk(True), mk(False)
    lm1 = bytes(ci.write_message(P1)); cr.read_message(lm1)
    lm2 = bytes(cr.write_message(P2)); ci.read_message(lm2)
    np_ = ci.noise_protocol
    c1["contraste_noiseprotocol"] = dict(
        msg1_igual=(lm1 == m1), msg2_igual=(lm2 == m2),
        h_igual=(bytes(ci.get_handshake_hash()) == I.h),
        k_i2r_igual=(bytes(np_.cipher_state_encrypt.k) == k_i2r),
        k_r2i_igual=(bytes(np_.cipher_state_decrypt.k) == k_r2i))
except Exception as ex:  # pragma: no cover
    c1["contraste_noiseprotocol"] = "NO EJECUTADO: %r" % (ex,)
OUT["C1"] = c1

# ---------------------------------------------------------------- C2: cadena de rutas
DST_SIG = b"KKUET-ROUTE-v1".ljust(16, b"\x00")
DST_HASH = b"KKUET-RBH-v1".ljust(16, b"\x00")
INF = 0xFFFF; MAX_BLOCKS = 32
def sat(a, b): return INF if (a == INF or b == INF or a + b >= INF) else a + b

class Node:
    def __init__(self, name, seed):
        self.name = name; self.sk = Ed25519PrivateKey.from_private_bytes(seed)
        self.pk = self.sk.public_key().public_bytes(**RAW)
        self.id = hashlib.sha3_256(self.pk).digest()
A, B, C, M = (Node(n, bytes([v]) * 32) for n, v in (("A", 0xA1), ("B", 0xB2), ("C", 0xC3), ("M", 0xD4)))
KEYS = {n.id: n.pk for n in (A, B, C, M)}

def header(target, epoch, seqno, count): return target + struct.pack(">QHBB", epoch, seqno, count, 0)
def body(signer, nxt, out_cost, in_cost, cum): return signer + nxt + struct.pack(">HHH", out_cost, in_cost, cum)
def sig_input(target, epoch, seqno, idx, prev_hash, b):
    return DST_SIG + target + struct.pack(">QHB", epoch, seqno, idx) + prev_hash + b
def block_hash(si, sig): return H(DST_HASH + si + sig)

def append_block(node, upd, nxt, out_cost, in_cost):
    """upd = None (origen) o (target, epoch, seqno, [(body, sig)...]). Devuelve nuevo upd."""
    target, epoch, seqno, blocks = upd
    ph = b"\x00" * 32; cum = 0
    for i, (b, s) in enumerate(blocks):
        ph = block_hash(sig_input(target, epoch, seqno, i, ph, b), s)
    if blocks:
        prev_in = struct.unpack(">H", blocks[-1][0][66:68])[0]
        prev_cum = struct.unpack(">H", blocks[-1][0][68:70])[0]
        eff = max(prev_in, out_cost); cum = sat(prev_cum, eff)
    b = body(node.id, nxt, out_cost, in_cost, cum)
    si = sig_input(target, epoch, seqno, len(blocks), ph, b)
    return (target, epoch, seqno, blocks + [(b, node.sk.sign(si))]), si, ph

def encode(upd):
    t, e, s, bl = upd
    return header(t, e, s, len(bl)) + b"".join(b + sg for b, sg in bl)

def verify(wire, my_id, neighbor_id, my_out_cost):
    if len(wire) < 44: return "R1 longitud"
    target = wire[:32]; epoch, seqno, count, flags = struct.unpack(">QHBB", wire[32:44])
    if flags != 0 or not (1 <= count <= MAX_BLOCKS) or len(wire) != 44 + 134 * count: return "R1 longitud/cabecera"
    if seqno == 0: return "R2 seqno reservado"
    ph = b"\x00" * 32; seen = set(); prev = None
    for i in range(count):
        blk = wire[44 + 134 * i: 44 + 134 * (i + 1)]; b, sg = blk[:70], blk[70:]
        signer, nxt = b[:32], b[32:64]; oc, ic, cum = struct.unpack(">HHH", b[64:70])
        if i == 0:
            if signer != target or oc != 0 or cum != 0: return "R3 bloque origen"
        else:
            if signer != prev["next"]: return "R4 Signer[i] != Next[i-1]"
            if not (1 <= oc <= INF): return "R6 coste"
            if cum != sat(prev["cum"], max(prev["in"], oc)): return "R7 acumulado"
        if not (1 <= ic <= INF): return "R6 coste"
        if signer in seen or signer == my_id: return "R5 ciclo"
        seen.add(signer)
        if signer not in KEYS: return "R8 clave desconocida"
        si = sig_input(target, epoch, seqno, i, ph, b)
        try: Ed25519PublicKey.from_public_bytes(KEYS[signer]).verify(sg, si)
        except InvalidSignature: return "R9 firma bloque %d" % i
        ph = block_hash(si, sg); prev = dict(next=nxt, **{"in": ic}, cum=cum)
    if prev["next"] != my_id: return "R10 Next final != yo"
    if wire[44 + 134 * (count - 1):][:32] != neighbor_id: return "R11 ultimo firmante != vecino"
    return "OK metrica=%d" % sat(prev["cum"], max(prev["in"], my_out_cost))

EPOCH, SEQ = 7, 0x0102
# costes (vistas): enlace B->A: A dice 200, B dice 200. Enlace C->B: B dice 400, C dice 401.
u0, si0, ph0 = append_block(A, (A.id, EPOCH, SEQ, []), B.id, 0, 200)
u1, si1, ph1 = append_block(B, u0, C.id, 200, 400)
w_ab, w_bc = encode(u0), encode(u1)
c2 = dict(
    nodos={n.name: dict(seed=hx(bytes([v]) * 32), pk_id=hx(n.pk), switch_id=hx(n.id))
           for n, v in ((A, 0xA1), (B, 0xB2), (C, 0xC3), (M, 0xD4))},
    target_epoch=EPOCH, route_seqno=SEQ,
    bloque0=dict(sig_input=hx(si0), prev_block_hash=hx(ph0), firma=hx(u0[3][0][1])),
    bloque1=dict(sig_input=hx(si1), prev_block_hash=hx(ph1), firma=hx(u1[3][1][1])),
    wire_A_a_B=hx(w_ab), wire_B_a_C=hx(w_bc),
    len_wire_A_a_B=len(w_ab), len_wire_B_a_C=len(w_bc), len_sig_input=len(si0))
T = {}
T["01 B verifica A->B (coste local B->A = 200)"] = verify(w_ab, B.id, A.id, 200)
T["02 C verifica B->C (coste local C->B = 401)"] = verify(w_bc, C.id, B.id, 401)
# truncado: M recibe la cadena completa (no es Next de nadie) y la corta tras el bloque 0, anadiendo el suyo
um, _, _ = append_block(M, u0, C.id, 1, 1)
T["03 truncado: M extiende bloque0 (Next=B)"] = verify(encode(um), C.id, M.id, 1)
# reutilizacion en otro destinatario: M reenvia a M2... el mensaje de B para C lo recibe M
T["04 reenvio a otro destinatario (M recibe lo dirigido a C)"] = verify(w_bc, M.id, B.id, 1)
# retransmision por un vecino distinto del ultimo firmante
T["05 C recibe de M la cadena firmada por B"] = verify(w_bc, C.id, M.id, 401)
# recombinacion: bloque 1 de otra ruta (otro seqno) pegado al bloque 0 de esta
v0, _, _ = append_block(A, (A.id, EPOCH, SEQ + 1, []), B.id, 0, 200)
v1, _, _ = append_block(B, v0, C.id, 200, 400)
T["06 recombinacion: bloque1 de seqno+1 sobre bloque0 de seqno"] = verify(encode((A.id, EPOCH, SEQ, [u0[3][0], v1[3][1]])), C.id, B.id, 401)
T["07 cambio de epoca en cabecera"] = verify(header(A.id, EPOCH + 1, SEQ, 2) + w_bc[44:], C.id, B.id, 401)
# metrica falsificada: B rebaja Out_Cost a 1 -> max() con In_Cost de A la anula
u1b, _, _ = append_block(B, u0, C.id, 1, 400)
T["08 B declara Out_Cost=1 (A declaro 200)"] = verify(encode(u1b), C.id, B.id, 401)
# acumulado manipulado manualmente por B (firma valida propia)
bb = body(B.id, C.id, 200, 400, 5); sgb = B.sk.sign(sig_input(A.id, EPOCH, SEQ, 1, ph1, bb))
T["09 B firma Cumulative=5 incoherente"] = verify(encode((A.id, EPOCH, SEQ, [u0[3][0], (bb, sgb)])), C.id, B.id, 401)
# bit alterado en In_Cost de A
w_bad = bytearray(w_bc); w_bad[44 + 67] ^= 1
T["10 bit alterado en In_Cost del bloque 0"] = verify(bytes(w_bad), C.id, B.id, 401)
# ciclo: C->B, B verifica y ve su propio ID
u2, _, _ = append_block(C, u1, B.id, 401, 400)
T["11 ciclo: B recibe cadena que ya contiene a B"] = verify(encode(u2), B.id, C.id, 400)
# retraccion: B pierde el enlace con A
ur, _, _ = append_block(B, u0, C.id, INF, 400)
T["12 retraccion: B con Out_Cost=0xFFFF"] = verify(encode(ur), C.id, B.id, 401)
# saturacion
ua, _, _ = append_block(A, (A.id, EPOCH, SEQ, []), B.id, 0, 65534)
ub, _, _ = append_block(B, ua, C.id, 65534, 10)
T["13 saturacion 65534 + 10"] = verify(encode(ub), C.id, B.id, 10)
T["14 longitud truncada en 1 byte"] = verify(w_bc[:-1], C.id, B.id, 401)
c2["pruebas"] = T
OUT["C2"] = c2

# ---------------------------------------------------------------- R1/R2: coste direccional
def cost(tx_enabled_sender, rx_locked_recv, rx_degraded_recv, rtt_us, penalty_recv, reverse_usable=1):
    usable = tx_enabled_sender & rx_locked_recv & ~rx_degraded_recv
    n = bin(usable).count("1")
    if n == 0 or reverse_usable == 0: return INF
    return min(65534, (800 // n) + (rtt_us // 1000) + penalty_recv)
cases = [
    ("8 fibras, RTT 40 us, sin penalizacion", (0xFF, 0xFF, 0x00, 40, 0)),
    ("8 TX, 6 RX bloqueadas", (0xFF, 0x3F, 0x00, 40, 0)),
    ("8 TX, 8 RX, 2 degradadas", (0xFF, 0xFF, 0x03, 40, 0)),
    ("emisor declara 8 TX, receptor solo ve 1", (0xFF, 0x01, 0x00, 40, 0)),
    ("0 fibras utiles", (0xFF, 0x00, 0x00, 40, 0)),
    ("3 fibras (800/3)", (0x07, 0x07, 0x00, 999, 0)),
    ("1 fibra, RTT 1000 us, penalizacion 200", (0x01, 0x01, 0x00, 1000, 200)),
    ("1 fibra, RTT 70 s (saturacion)", (0x01, 0x01, 0x00, 70_000_000, 0)),
    ("64 fibras", ((1 << 64) - 1, (1 << 64) - 1, 0, 0, 0)),
    ("direccion contraria sin fibras utiles", (0xFF, 0xFF, 0x00, 40, 0, 0)),
]
OUT["R1R2"] = [dict(caso=n, args=[hex(a[0]), hex(a[1]), hex(a[2])] + list(a[3:]), coste=cost(*a)) for n, a in cases]
OUT["R1R2_efectivo"] = [dict(vista_emisor=a, vista_receptor=b, efectivo=max(a, b))
                        for a, b in ((100, 100), (1, 100), (100, 1), (100, INF), (INF, 100))]
json.dump(OUT, sys.stdout, indent=1, ensure_ascii=False)
