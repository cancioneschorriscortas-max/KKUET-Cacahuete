#!/usr/bin/env python3
"""KKUET - tercera ronda: contenido unico por (epoca, secuencia), Link_Session_ID real,
sondas de perdida, identificadores y estado persistente.

Dependencias: cryptography. Uso: python3 kkuet_vectors_r3.py > kkuet_vectors_r3.json
Nota: las firmas de este script se verifican con la funcion de OpenSSL (claves honestas);
el verificador estricto KKUET esta en kkuet_vectors_r2.py.
"""
import hashlib, hmac, json, math, random, struct, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives import serialization as ser
from cryptography.exceptions import InvalidSignature, InvalidTag

RAW = dict(encoding=ser.Encoding.Raw, format=ser.PublicFormat.Raw)
hx = lambda b: b.hex()
H = lambda b: hashlib.sha256(b).digest()
HM = lambda k, d: hmac.new(k, d, hashlib.sha256).digest()
pad16 = lambda s: s.ljust(16, b"\x00")
OUT = {}
INF = 0xFFFF
def sat(x, y): return INF if (x == INF or y == INF or x + y >= INF) else x + y

class Node:
    def __init__(s, name, v):
        s.name = name; s.seed = bytes([v]) * 32; s.sk = Ed25519PrivateKey.from_private_bytes(s.seed)
        s.pk = s.sk.public_key().public_bytes(**RAW); s.id = hashlib.sha3_256(s.pk).digest()
NA, NB, NC, ND, NE, NM = (Node(n, v) for n, v in (("A", 0xA1), ("B", 0xB2), ("C", 0xC3), ("D", 0xD5), ("E", 0xE6), ("M", 0xD4)))
KEYS = {n.id: n.pk for n in (NA, NB, NC, ND, NE, NM)}
def ed_ok(pk, msg, sig):
    try: Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg); return True
    except InvalidSignature: return False

# ============================================================ 2. Handshake de enlace y Link_Session_ID
def xpub(priv): return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(**RAW)
def hello(mtype, port, node_id, boot, nonce, eph_pub):          # 92 bytes
    return bytes([mtype, 0x03]) + struct.pack(">H", port) + node_id + struct.pack(">Q", boot) + nonce + eph_pub
def link_session(n1, n2, port1, port2, boot1, boot2, nonce1, nonce2, e1, e2):
    """El iniciador es el extremo con Switch_ID menor (comparacion de bytes)."""
    if n1.id > n2.id: n1, n2, port1, port2, boot1, boot2, nonce1, nonce2, e1, e2 = n2, n1, port2, port1, boot2, boot1, nonce2, nonce1, e2, e1
    HI = hello(0x01, port1, n1.id, boot1, nonce1, xpub(e1)); HR = hello(0x02, port2, n2.id, boot2, nonce2, xpub(e2))
    TH = H(b"KKUET-LINK-TH-v1" + HI + HR)
    auth_i = n1.sk.sign(pad16(b"KKUET-LINK-AU-I") + TH); auth_r = n2.sk.sign(pad16(b"KKUET-LINK-AU-R") + TH)
    dh = X25519PrivateKey.from_private_bytes(e1).exchange(X25519PublicKey.from_public_bytes(xpub(e2)))
    assert dh != b"\x00" * 32
    prk = HM(TH, dh)
    k_i2r, k_r2i, k_c = (HM(prk, lab + b"\x01") for lab in (b"KKUET-LINK i2r", b"KKUET-LINK r2i", b"KKUET-LINK confirm"))
    return dict(iniciador=n1.name, respondedor=n2.name, HELLO_I=HI, HELLO_R=HR, TH=TH, AUTH_I=auth_i, AUTH_R=auth_r,
                dh=dh, k_i2r=k_i2r, k_r2i=k_r2i, CONFIRM_I=HM(k_c, b"I" + TH), CONFIRM_R=HM(k_c, b"R" + TH),
                LSID=H(pad16(b"KKUET-LSID-v1") + TH)[:16])
nA, nB = bytes(range(0x10, 0x20)), bytes(range(0x30, 0x40)); eA, eB = bytes(range(0x80, 0xA0)), bytes(range(0xA0, 0xC0))
S1 = link_session(NA, NB, 1, 4, 41, 17, nA, nB, eA, eB)
assert len(S1["HELLO_I"]) == 92
ls = {k: (hx(v) if isinstance(v, bytes) else v) for k, v in S1.items()}
ls["entradas"] = dict(A_port=1, B_port=4, A_boot=41, B_boot=17, A_nonce=hx(nA), B_nonce=hx(nB), A_eph_priv=hx(eA), B_eph_priv=hx(eB),
                      A_eph_pub=hx(xpub(eA)), B_eph_pub=hx(xpub(eB)), A_switch_id=hx(NA.id), B_switch_id=hx(NB.id), A_pk_id=hx(NA.pk), B_pk_id=hx(NB.pk))
lt = {}
lt["01 AUTH_I verifica sobre TH"] = ed_ok(NA.pk, pad16(b"KKUET-LINK-AU-I") + S1["TH"], S1["AUTH_I"])
lt["02 AUTH_R verifica sobre TH"] = ed_ok(NB.pk, pad16(b"KKUET-LINK-AU-R") + S1["TH"], S1["AUTH_R"])
lt["03 AUTH_I no vale como AUTH_R (separacion de dominio)"] = ed_ok(NA.pk, pad16(b"KKUET-LINK-AU-R") + S1["TH"], S1["AUTH_I"])
S2 = link_session(NA, NB, 1, 4, 42, 17, nA, nB, eA, eB)
lt["04 reinicio de A con el MISMO nonce y efimera (fallo del RNG), Boot_Counter 41->42: LSID distinto"] = S2["LSID"] != S1["LSID"]
lt["04b LSID tras reinicio"] = hx(S2["LSID"])
S3 = link_session(NA, NB, 1, 4, 41, 17, bytes(range(0x11, 0x21)), nB, eA, eB)
lt["05 sesion nueva (nonce de A distinto): LSID distinto"] = S3["LSID"] != S1["LSID"]
S4 = link_session(NA, NB, 2, 4, 41, 17, nA, nB, eA, eB)
lt["06 enlace paralelo (otro puerto de A): LSID distinto"] = S4["LSID"] != S1["LSID"]
# suplantacion: un intermediario cambia el Switch_ID del respondedor en HELLO_R que ve A
HR_t = hello(0x02, 4, NM.id, 17, nB, xpub(eB)); TH_A = H(b"KKUET-LINK-TH-v1" + S1["HELLO_I"] + HR_t)
lt["07 HELLO_R con Switch_ID sustituido: A rechaza AUTH_R (B firmo otro TH)"] = not ed_ok(NB.pk, pad16(b"KKUET-LINK-AU-R") + TH_A, S1["AUTH_R"])
lt["08 M reutiliza AUTH_R de B bajo su identidad: rechazado"] = not ed_ok(NM.pk, pad16(b"KKUET-LINK-AU-R") + TH_A, S1["AUTH_R"])
lt["09 ambos extremos derivan las mismas claves (DH simetrico)"] = (
    X25519PrivateKey.from_private_bytes(eB).exchange(X25519PublicKey.from_public_bytes(xpub(eA))) == S1["dh"])
ls["pruebas"] = lt
OUT["2_link_session"] = ls

def quick_lsid(n1, n2, tag):                 # sesiones auxiliares con transcript real y entradas deterministas
    r = random.Random(tag)
    return link_session(n1, n2, 1, 1, 1, 1, r.randbytes(16), r.randbytes(16), r.randbytes(32), r.randbytes(32))["LSID"]
L_AB, L_BC, L_AD, L_DC, L_BE, L_EC = S1["LSID"], quick_lsid(NB, NC, "BC"), quick_lsid(NA, ND, "AD"), quick_lsid(ND, NC, "DC"), quick_lsid(NB, NE, "BE"), quick_lsid(NE, NC, "EC")

# ============================================================ 1. Bloque v3 (Block_Rev) y estado del receptor
DST_SIG, DST_HASH = pad16(b"KKUET-ROUTE-v3"), pad16(b"KKUET-RBH-v3")
BL = 152
def body(signer, nxt, lsid, rev, oc, ic, cum): return signer + nxt + lsid + struct.pack(">HHHH", rev, oc, ic, cum)   # 88
def sig_input(t, e, s, i, ph, b): return DST_SIG + t + struct.pack(">QHB", e, s, i) + ph + b                          # 179
def append(node, upd, nxt, lsid, rev, oc, ic):
    t, e, s, bl = upd; ph = b"\x00" * 32; cum = 0
    for i, (b_, sg_) in enumerate(bl): ph = H(DST_HASH + sig_input(t, e, s, i, ph, b_) + sg_)
    if bl:
        pin, pcum = struct.unpack(">HH", bl[-1][0][84:88]); cum = sat(pcum, max(pin, oc))
    b_ = body(node.id, nxt, lsid, rev, oc, ic, cum)
    return (t, e, s, bl + [(b_, node.sk.sign(sig_input(t, e, s, len(bl), ph, b_)))])
def encode(u): return u[0] + struct.pack(">QHBB", u[1], u[2], len(u[3]), 0) + b"".join(x + y for x, y in u[3])

T_VALID, MAX_EDGES = 180, 256
class Receiver:
    def __init__(s, me): s.me = me; s.st = {}; s.links = {}          # links: vecino -> (LSID vivo, coste local)
    def rx(s, wire, neigh, now):
        if len(wire) < 44: return "R1 longitud"
        t = wire[:32]; e, q, cnt, fl = struct.unpack(">QHBB", wire[32:44])
        if fl or not 1 <= cnt <= 32 or len(wire) != 44 + BL * cnt: return "R1 longitud/cabecera"
        if q == 0: return "R2 seqno reservado"
        ph = b"\x00" * 32; seen = set(); prev = None; edges = []
        for i in range(cnt):
            blk = wire[44 + BL * i: 44 + BL * (i + 1)]; b_, sg = blk[:88], blk[88:]
            signer, nxt, lsid = b_[:32], b_[32:64], b_[64:80]; rev, oc, ic, cum = struct.unpack(">HHHH", b_[80:88])
            if i == 0:
                if signer != t or oc != 0 or cum != 0: return "R3 bloque origen"
            else:
                if signer != prev["next"]: return "R4 Signer[i] != Next[i-1]"
                if not 1 <= oc <= INF: return "R6 coste"
                if cum != sat(prev["cum"], max(prev["in"], oc)): return "R7 acumulado"
            if not 1 <= ic <= INF: return "R6 coste"
            if signer in seen or signer == s.me: return "R5 ciclo"
            seen.add(signer)
            if signer not in KEYS: return "R8 clave desconocida"
            si = sig_input(t, e, q, i, ph, b_)
            if not ed_ok(KEYS[signer], si, sg): return "R9 firma bloque %d" % i
            ph = H(DST_HASH + si + sg); prev = dict(next=nxt, cum=cum, lsid=lsid, signer=signer, **{"in": ic})
            edges.append(((signer, nxt), rev, H(si)))
        if prev["next"] != s.me: return "R10 Next final != yo"
        if prev["signer"] != neigh: return "R11 ultimo firmante != vecino"
        lsid_live, my_out = s.links[neigh]
        if prev["lsid"] != lsid_live: return "R12 Link_Session_ID"
        st = s.st.get(t); fresh = None
        if st is None or e > st["e"] or (e == st["e"] and q > st["q"]): fresh = dict(e=e, q=q, t0=now, edges={})
        elif e < st["e"]: return "R13 epoca antigua"
        elif q < st["q"]: return "R14 secuencia antigua"
        elif now - st["t0"] > T_VALID: return "R15 caducado"
        tab = (fresh or st)["edges"]; nuevo = 0
        for key, rev, dg in edges:                                    # validar todo antes de modificar el estado
            if key in tab:
                r0, d0 = tab[key]
                if rev < r0: return "R16 bloque sustituido (rev %d < %d) de %s" % (rev, r0, NAME[key[0]])
                if rev == r0 and dg != d0: return "R17 EQUIVOCACION de %s: dos contenidos con la misma revision" % NAME[key[0]]
            else: nuevo += 1
        if len(tab) + nuevo > MAX_EDGES: return "R18 tabla de aristas llena"
        if fresh: s.st[t] = fresh
        for key, rev, dg in edges: tab[key] = (rev, dg)
        return "aceptado, metrica=%d" % sat(prev["cum"], max(prev["in"], my_out))
NAME = {n.id: n.name for n in (NA, NB, NC, ND, NE, NM)}
E0, Q0 = (41 << 32) | 0, 0x0102
org = lambda q=Q0: (NA.id, E0, q, [])
RC = Receiver(NC.id); RC.links = {NB.id: (L_BC, 401), ND.id: (L_DC, 300), NE.id: (L_EC, 250)}
rt = []
def step(name, upd, neigh, now, rcv=None, wire=None):
    rt.append(dict(caso=name, t=now, resultado=(rcv or RC).rx(wire or encode(upd), neigh.id, now)))
a_b0 = append(NA, org(), NB.id, L_AB, 0, 0, 200)                      # A->B rev 0, In_Cost 200
b_c0 = append(NB, a_b0, NC.id, L_BC, 0, 200, 400)                     # B->C rev 0, In_Cost 400
step("01 anuncio B->C, revision 0", b_c0, NB, 0)
step("02 mismo anuncio repetido (identico)", b_c0, NB, 5)
a_d0 = append(NA, org(), ND.id, L_AD, 0, 0, 150); d_c0 = append(ND, a_d0, NC.id, L_DC, 0, 150, 300)
step("03 variante legitima por otro vecino (D), misma epoca y secuencia", d_c0, ND, 6)
b_c1 = append(NB, a_b0, NC.id, L_BC, 1, 200, 800)                     # el enlace C->B empeora
step("04 cambio legitimo de coste: B firma revision 1 (In_Cost 800)", b_c1, NB, 20)
step("05 REUTILIZACION: se presenta de nuevo la revision 0 de B (In_Cost 400)", b_c0, NB, 25)
b_c1x = append(NB, a_b0, NC.id, L_BC, 1, 200, 300)
step("06 EQUIVOCACION: otro contenido de B con revision 1 (In_Cost 300)", b_c1x, NB, 26)
# bloque aguas arriba sustituido: A reanuncia a B con revision 1 (In_Cost 500); C lo aprende por E
a_b1 = append(NA, org(), NB.id, L_AB, 1, 0, 500)
b_e = append(NB, a_b1, NE.id, L_BE, 0, 500, 100); e_c = append(NE, b_e, NC.id, L_EC, 0, 100, 250)
step("07 C aprende por E que A->B esta en revision 1", e_c, NE, 30)
b_c2_old = append(NB, a_b0, NC.id, L_BC, 2, 200, 800)                 # B oculta el nuevo bloque de A
step("08 B presenta su revision 2 sobre el bloque A->B revision 0 ya sustituido", b_c2_old, NB, 31)
b_c2 = append(NB, a_b1, NC.id, L_BC, 2, 500, 800)
step("09 B presenta su revision 2 sobre A->B revision 1", b_c2, NB, 32)
a_b_n = append(NA, org(Q0 + 1), NB.id, L_AB, 0, 0, 200); b_c_n = append(NB, a_b_n, NC.id, L_BC, 0, 200, 400)
step("10 secuencia nueva: las revisiones vuelven a 0 y se aceptan", b_c_n, NB, 60)
step("11 anuncio de la secuencia anterior", b_c1, NB, 61)
step("12 misma secuencia fuera de plazo (t0=60, t=241)", b_c_n, NB, 241)
bad = bytearray(encode(b_c_n)); bad[44 + 81] ^= 1                     # Block_Rev del bloque 0 alterado en transito
step("13 Block_Rev alterado sin volver a firmar", None, NB, 62, wire=bytes(bad))
RC2 = Receiver(NC.id); RC2.links = dict(RC.links)
step("14 RIESGO ABIERTO: receptor que nunca vio la revision 1 acepta la revision 0", b_c0, NB, 25, RC2)
OUT["1_contenido_unico"] = dict(len_bloque=BL, len_sig_input=len(sig_input(NA.id, 0, 1, 0, b"\x00" * 32, b"\x00" * 88)),
    target_epoch=E0, route_seqno=Q0, lsid=dict(AB=hx(L_AB), BC=hx(L_BC)),
    wire_B_a_C_rev0=hx(encode(b_c0)), wire_B_a_C_rev1=hx(encode(b_c1)), wire_B_a_C_rev1_equivoco=hx(encode(b_c1x)), pruebas=rt)

# ============================================================ 3. Sondas de perdida
pr = {}
W = 256
per_attempt = 2.0 ** -64
win_per_year = 365 * 86400 * 100 / W
pr["prob_falsificacion_por_intento"] = per_attempt
pr["ventanas_por_ano_a_100_sondas_s"] = round(win_per_year)
pr["riesgo_acumulado_1_ano_un_intento_por_ventana"] = win_per_year * per_attempt
pr["riesgo_acumulado_10_anos_10000_enlaces"] = win_per_year * 10 * 10000 * per_attempt
pr["intentos_para_riesgo_del_50_pct"] = math.log(2) * 2.0 ** 64
pr["colision_de_nonce_en_una_ventana_de_256"] = (W * (W - 1) / 2) * per_attempt
pr["colision_de_nonce_en_un_ano"] = (W * (W - 1) / 2) * per_attempt * win_per_year
pr["token_128_bits_prob_por_intento"] = 2.0 ** -128
# Ataque al esquema de la ronda 2: el receptor tiene la clave y descifra SIN verificar el tag
k_link = S1["k_i2r"]; rngp = random.Random(77)
def aead_nonce(ctr): return b"\x00" * 4 + struct.pack("<Q", ctr)
def raw_decrypt(key, ctr, ct):               # ChaCha20 sin Poly1305; los datos empiezan en el bloque 1 (RFC 8439)
    d = Cipher(algorithms.ChaCha20(key, struct.pack("<I", 1) + aead_nonce(ctr)), mode=None).decryptor()
    return d.update(ct)
probe_nonce = rngp.randbytes(8); payload = struct.pack(">I", 1000) + probe_nonce + rngp.randbytes(244)   # 256 bytes
frame = ChaCha20Poly1305(k_link).encrypt(aead_nonce(9), payload, b"")
corrupt = bytearray(frame); corrupt[100] ^= 0x10            # un bit erroneo fuera del nonce de la sonda
try: ChaCha20Poly1305(k_link).decrypt(aead_nonce(9), bytes(corrupt), b""); aead_res = "ACEPTADA"
except InvalidTag: aead_res = "rechazada (trama 'perdida' para un receptor honesto)"
recovered = raw_decrypt(k_link, 9, bytes(corrupt[:-16]))[4:12]
pr["ataque_ronda2"] = dict(trama_corrupta_AEAD=aead_res, nonce_recuperado_sin_verificar_tag=(recovered == probe_nonce),
                           acuse_XOR_falso_aceptado=(recovered == probe_nonce))
def token(lsid, pid, pl): return H(pad16(b"KKUET-PROBE-v2") + lsid + struct.pack(">I", pid) + pl)[:8]
tok_true = token(L_AB, 1000, payload); tok_corrupt = token(L_AB, 1000, raw_decrypt(k_link, 9, bytes(corrupt[:-16])))
tries = 0; fixed = None
for bit in range(len(payload) * 8):          # correccion por fuerza bruta de 1 bit usando el tag como oraculo
    c2 = bytearray(corrupt); c2[bit // 8] ^= 1 << (bit % 8); tries += 1
    try: fixed = ChaCha20Poly1305(k_link).decrypt(aead_nonce(9), bytes(c2), b""); break
    except InvalidTag: pass
n_bits = len(payload) * 8
pr["token_v2"] = dict(token_correcto=hx(tok_true), token_desde_trama_corrupta=hx(tok_corrupt), coincide=(tok_true == tok_corrupt),
    fuerza_bruta_1_bit=dict(intentos=tries, recuperado=(fixed == payload)),
    candidatos_por_numero_de_bits_erroneos={str(t): float(math.comb(n_bits, t)) for t in (1, 2, 3, 4, 8, 16)})
def ack_tag(lsid, first, bitmap, tokens): return H(pad16(b"KKUET-PACK-v2") + lsid + struct.pack(">I", first) + bitmap + b"".join(tokens))[:8]
toks = [token(L_AB, 2000 + i, rngp.randbytes(256)) for i in range(W)]
got = [i % 50 != 7 for i in range(W)]                      # 5 sondas perdidas
bm = bytes(sum((1 << b) for b in range(8) if got[8 * j + b]) for j in range(32))
tag = ack_tag(L_AB, 2000, bm, [t for t, g in zip(toks, got) if g])
def x_check(lsid, first, bitmap, tag_):
    g = [(bitmap[i // 8] >> (i % 8)) & 1 for i in range(W)]
    return ack_tag(lsid, first, bitmap, [t for t, f in zip(toks, g) if f]) == tag_
at = {}
at["acuse honesto (251 de 256)"] = x_check(L_AB, 2000, bm, tag)
bm_all = b"\xff" * 32
at["bitmap manipulado: declara las 256 con la etiqueta honesta"] = x_check(L_AB, 2000, bm_all, tag)
at["bitmap manipulado: declara las 256 e inventa los 5 tokens que faltan"] = x_check(L_AB, 2000, bm_all,
    ack_tag(L_AB, 2000, bm_all, [t if g else b"\x00" * 8 for t, g in zip(toks, got)]))
bm_less = bytes([bm[0] & 0xFE]) + bm[1:]
at["declara menos de lo recibido (permitido: solo encarece)"] = x_check(L_AB, 2000, bm_less,
    ack_tag(L_AB, 2000, bm_less, [t for i, (t, g) in enumerate(zip(toks, got)) if g and i != 0]))
at["replay del acuse en otra ventana (First_Probe_ID 2256)"] = x_check(L_AB, 2256, bm, tag)
at["replay del acuse en otra sesion de enlace"] = x_check(L_BC, 2000, bm, tag)
pr["acuse_v2"] = dict(etiqueta=hx(tag), pruebas=at)
# separacion ida/vuelta: cada ventana se acusa en 3 mensajes consecutivos
def sim(pf, prr, redund, n_win, seed):
    r = random.Random(seed); lost = 0; unk = 0
    for _ in range(n_win):
        fwd_lost = sum(r.random() < pf for _ in range(W))
        if all(r.random() < prr for _ in range(redund)): unk += 1; lost += W
        else: lost += fwd_lost
    return dict(perdida_ida_real=pf, perdida_vuelta=prr, copias_del_acuse=redund, ventanas=n_win,
                ventanas_sin_acuse=unk, perdida_estimada=round(lost / (n_win * W), 6))
pr["separacion_ida_vuelta"] = [sim(0.002, 0.05, 1, 4000, 1), sim(0.002, 0.05, 3, 4000, 1), sim(0.002, 0.0, 3, 4000, 1), sim(0.0, 0.05, 3, 4000, 1)]
pr["sesgo_teorico_con_3_copias_y_5pct_vuelta"] = 0.05 ** 3
OUT["3_sondas"] = pr

# ============================================================ 4. Identificadores y estado persistente
idn = {}
def coll(n, bits): return -math.expm1(-n * (n - 1) / 2 / 2.0 ** bits)
idn["colision_si_se_eligieran_al_azar_sin_comprobar"] = [dict(sesiones_activas=n, bits32=coll(n, 32), bits64=coll(n, 64)) for n in (100, 1000, 10000, 65536, 1000000)]
class SidTable:
    def __init__(s, rng): s.active = set(); s.quar = set(); s.rng = rng; s.retries = 0
    def alloc(s):
        while True:
            v = s.rng.getrandbits(32)
            if v != 0 and v not in s.active and v not in s.quar: s.active.add(v); return v
            s.retries += 1
    def close(s, v): s.active.discard(v); s.quar.add(v)
tb = SidTable(random.Random(4)); ids = [tb.alloc() for _ in range(200000)]
idn["asignacion_con_comprobacion"] = dict(sesiones=len(ids), duplicados=len(ids) - len(set(ids)), reintentos=tb.retries)
def epoch(boot, wrap): return (boot << 32) | wrap
idn["epoca"] = [dict(boot=b, wrap=w, epoca=epoch(b, w)) for b, w in ((41, 0), (41, 1), (41, 4000000), (42, 0))]
idn["epoca_orden_correcto"] = epoch(41, 0) < epoch(41, 1) < epoch(41, 4000000) < epoch(42, 0)
def hedged_eph(rng_out, boot, idx): return H(pad16(b"KKUET-EPH-v1") + rng_out + struct.pack(">IQ", boot, idx))
r0 = bytes(32)
idn["efimera_reforzada"] = dict(misma_salida_RNG_boot_41=hx(hedged_eph(r0, 41, 0)), misma_salida_RNG_boot_42=hx(hedged_eph(r0, 42, 0)),
    misma_salida_RNG_boot_41_indice_1=hx(hedged_eph(r0, 41, 1)), todas_distintas=len({hedged_eph(r0, 41, 0), hedged_eph(r0, 42, 0), hedged_eph(r0, 41, 1)}) == 3)
K_STATE = H(b"clave de estado sellada por el TPM (marcador para el vector)")
def state_pack(boot, widx, table):
    b = b"KKST" + struct.pack(">III", boot, widx, len(table)) + b"".join(t + struct.pack(">Q", e) for t, e in sorted(table.items()))
    return b + HM(K_STATE, b)
def state_load(blob, tpm_boot_before_increment):
    if blob is None: return "ARRANQUE EN FRIO: sin fichero"
    if len(blob) < 48 or blob[:4] != b"KKST" or not hmac.compare_digest(HM(K_STATE, blob[:-32]), blob[-32:]): return "ARRANQUE EN FRIO: MAC invalido"
    boot, widx, n = struct.unpack(">III", blob[4:16])
    if boot != tpm_boot_before_increment: return "ARRANQUE EN FRIO: fichero del arranque %d, el TPM dice %d (rollback o apagado sin sellar)" % (boot, tpm_boot_before_increment)
    return "cargado: %d destinos, escritura %d" % (n, widx)
f_41_1 = state_pack(41, 1, {NA.id: epoch(7, 0)}); f_41_2 = state_pack(41, 2, {NA.id: epoch(8, 0), NB.id: epoch(3, 2)}); f_40 = state_pack(40, 9, {NA.id: epoch(6, 0)})
bad = bytearray(f_41_2); bad[20] ^= 1
idn["estado"] = dict(fichero_ejemplo=hx(f_41_2), pruebas={
    "01 fichero del ultimo arranque (41), TPM = 41": state_load(f_41_2, 41),
    "02 fichero alterado": state_load(bytes(bad), 41),
    "03 rollback a un fichero del arranque 40": state_load(f_40, 41),
    "04 sin fichero": state_load(None, 41),
    "05 RIESGO ABIERTO: rollback a una escritura anterior del MISMO arranque": state_load(f_41_1, 41)})
idn["escrituras_TPM"] = "1 incremento de Boot_Counter por arranque; 0 por agotamiento de secuencia; 0 por destino"
OUT["4_identificadores_estado"] = idn
json.dump(OUT, sys.stdout, indent=1, ensure_ascii=False)
