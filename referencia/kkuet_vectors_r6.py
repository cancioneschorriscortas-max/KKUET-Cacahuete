#!/usr/bin/env python3
"""KKUET R6 - reloj, revocacion (KKUET_SRL), autorizacion de vecinos, integracion e interoperabilidad con Go.

Requiere en el mismo directorio kkuet_vectors_r2.py .. kkuet_vectors_r5.py y, para el grupo X, el binario
gopeer/kkuetpeer (codigo en gopeer/main.go; compilar con: cd gopeer && go build -o kkuetpeer .).
Uso: python3 kkuet_vectors_r6.py > kkuet_vectors_r6.json      (tarda ~1 min: reejecuta las rondas 4 y 5)

AVISO: relojes, TPM y flash son simulados. Las claves son vectores publicos de prueba.
"""
import contextlib, hashlib, hmac, io, json, os, random, struct, subprocess, sys, tempfile, warnings
with contextlib.redirect_stdout(io.StringIO()), warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import kkuet_vectors_r5 as r5
r2, r3, r4 = r5.r2, r5.r3, r5.r4
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

H, HM, pad16, hx = r3.H, r3.HM, r3.pad16, r3.hx
NA, NB, NC, ND, NE, NM = r3.NA, r3.NB, r3.NC, r3.ND, r3.NE, r3.NM
NAMES = {n.id: n.name for n in (NA, NB, NC, ND, NE, NM)}
strict_ok = r5.strict_ok
ROOT, INTER, ROGUE = r5.ROOT, r5.INTER, r5.ROGUE
NB_, NA_, NOW = r5.NB_, r5.NA_, r5.NOW
RES = {}; DEM = {}; NODEM = {}
def T(g, tid, objetivo, estado, ataque, esperado, obtenido, dem=None, nodem=None):
    RES.setdefault(g, {"pruebas": []})["pruebas"].append(dict(id=tid, objetivo=objetivo, estado_inicial=estado, mensaje_o_ataque=ataque,
        resultado_esperado=esperado, resultado_obtenido=obtenido, coincide=(esperado == obtenido), demuestra=dem or DEM[g], no_demuestra=nodem or NODEM[g]))

# ============================================================ certificados con lista de vecinos, SRL, reloj
ADJ = {NA: [NB], NB: [NA, NC], NC: [NB, ND, NE], ND: [NC], NE: [NC], NM: []}
SER = {NA: 2001, NB: 2002, NC: 2003, ND: 2004, NE: 2005, NM: 2006}
def dh_priv(n): return H(b"dh estatica de " + n.name.encode())
def mkcert(n, nb=NB_, na=NA_, neigh=None, serial=None, with_list=True):
    ex = r5.tlv(1, False, b"".join(sorted(x.id for x in (ADJ[n] if neigh is None else neigh)))) if with_list else b""
    return r5.cert(INTER, 3, serial or SER[n], n.pk, r3.xpub(dh_priv(n)), nb, na, ex)
CERT = {n.id: mkcert(n) for n in ADJ}
c_root = r5.cert(ROOT, 1, 1, ROOT.pk, bytes(32), NB_, NA_ + 10 * 31536000, r5.tlv(2, True, b"\x01"))
c_int = r5.cert(ROOT, 2, 2, INTER.pk, bytes(32), NB_, NA_ + 5 * 31536000, r5.tlv(2, True, b"\x00"))
CH = [c_int, c_root]; ROOTS = {ROOT.kid}; CAS = {ROOT.kid: ROOT.pk, INTER.kid: INTER.pk}

def srl(ca, number, issued, nxt, serials, sort=True, signer=None):
    ss = sorted(serials) if sort else list(serials)
    b = b"KKR1\x01\x00\x00\x00" + ca.kid + struct.pack(">QQQI", number, issued, nxt, len(ss)) + b"".join(struct.pack(">Q", v) for v in ss)
    return b + (signer or ca).sk.sign(pad16(b"KKUET-SRL-v1") + b)
def srl_parse(s, cas=CAS):
    if len(s) < 132 or s[:4] != b"KKR1" or s[4] != 1 or s[5:8] != b"\x00\x00\x00": return "S01 formato"
    n = struct.unpack(">I", s[64:68])[0]
    if n > 65536 or len(s) != 132 + 8 * n: return "S01 formato"
    ser = [struct.unpack(">Q", s[68 + 8 * i:76 + 8 * i])[0] for i in range(n)]
    if any(ser[i] <= ser[i - 1] for i in range(1, n)): return "S02 series no ordenadas o repetidas"
    pk = cas.get(s[8:40])
    if pk is None: return "S04 emisor desconocido"
    if not strict_ok(pk, pad16(b"KKUET-SRL-v1") + s[:68 + 8 * n], s[68 + 8 * n:]): return "S03 firma"
    return dict(issuer=s[8:40], number=struct.unpack(">Q", s[40:48])[0], issued=struct.unpack(">Q", s[48:56])[0], nxt=struct.unpack(">Q", s[56:64])[0], serials=set(ser), raw=s)
SKEW, T_SYNC_MAX, FLOOR_MARGIN, SRL_GRACE = 300, 86400, 300, 86400
class Clock:
    def __init__(s, rtc, floor=0): s.rtc = rtc; s.floor = floor; s.state = "UNSYNCED"; s.est = None; s.t0 = None
    def now(s): return max(s.rtc, s.floor) if s.state == "UNSYNCED" else max(s.est, s.floor)
    def advance(s, dt):
        s.rtc += dt
        if s.est is not None:
            s.est += dt
            if s.state == "SYNCED" and s.est - s.t0 > T_SYNC_MAX: s.state = "HOLDOVER"
    def on_ca_time(s, t): s.floor = max(s.floor, t)
    def on_quorum(s, pairs, f=1):
        vals = sorted(dict(pairs).values())
        if len(vals) < 2 * f + 1: return "insuficiente: %d de %d declaraciones" % (len(vals), 2 * f + 1)
        v = vals[f]; s.est = max(v, s.floor); s.t0 = s.est; s.state = "SYNCED"; s.floor = max(s.floor, v - FLOOR_MARGIN); return "SYNCED"
    def check(s, nb, na):
        if s.floor > na: return "C17 caducado (cota inferior)"
        k = 0 if s.state == "UNSYNCED" else SKEW
        if s.now() - k > na: return "C17 caducado"
        if s.now() + k < nb: return "C16 aun no valido"
        return None
class Store:
    def __init__(s, clock, anchor=None): s.c = clock; s.d = {}; s.anchor = anchor
    def accept(s, raw):
        p = srl_parse(raw)
        if isinstance(p, str): return p
        if s.c.state != "UNSYNCED" and p["issued"] > s.c.now() + SKEW: return "S07 emitida en el futuro"
        old = s.d.get(p["issuer"])
        if old:
            if p["number"] < old["number"]: return "S05 numero no creciente"
            if p["number"] == old["number"]: return "OK (ya la tenia)" if p["raw"] == old["raw"] else "S06 EQUIVOCACION de la CA"
        s.d[p["issuer"]] = p; s.c.on_ca_time(p["issued"])
        if s.anchor: s.anchor.write(s.c.now(), critical=True)
        return "OK"
    def status(s, issuer):
        p = s.d.get(issuer)
        if p is None: return "sin lista"
        return "caducada" if s.c.now() > p["nxt"] + SRL_GRACE else "vigente"
def validate6(leaf, chain, clock, store, roots=ROOTS):
    d = r5.parse(leaf)
    if isinstance(d, str): return d
    if d["type"] != 3: return "C15 tipo inesperado"
    depth = 0
    while True:
        e = clock.check(d["nb"], d["na"])
        if e: return e
        if d["type"] == 1:
            if d["issuer"] != d["subject"] or d["subject"] not in roots: return "C18 raiz no confiable"
            return "OK" if strict_ok(d["pk"], pad16(b"KKUET-CERT-v1") + d["tbs"], d["sig"]) else "C19 firma"
        pi = next((p for p in (r5.parse(c) for c in chain) if not isinstance(p, str) and p["subject"] == d["issuer"]), None)
        if pi is None: return "C20 emisor no encontrado"
        if pi["type"] == 3: return "C21 el emisor no es una CA"
        if not strict_ok(pi["pk"], pad16(b"KKUET-CERT-v1") + d["tbs"], d["sig"]): return "C19 firma"
        if store.status(d["issuer"]) != "vigente": return "C24 sin lista de revocacion vigente del emisor (%s)" % store.status(d["issuer"])
        if d["serial"] in store.d[d["issuer"]]["serials"]: return "C23 revocado" if depth == 0 else "C23 emisor revocado"
        depth += 1
        if depth > 2: return "C22 cadena demasiado larga"
        d = pi
FAR = NA_ + 30 * 86400
S_INT1, S_ROOT1 = srl(INTER, 1, NOW - 1000, FAR, []), srl(ROOT, 1, NOW - 1000, FAR, [])
def mkstore(clock, extra=(), anchor=None):
    st = Store(clock, anchor); st.accept(S_ROOT1); st.accept(S_INT1); [st.accept(x) for x in extra]; return st

# ============================================================ G_T: reloj
G = "T_reloj"
DEM[G] = "La politica de referencia da ese veredicto con relojes simulados y firmas reales."
NODEM[G] = "No hay reloj fisico ni deriva real. La hora 'real' es un entero del guion de prueba."
def time_stmt(wit, req_id, nonce, utc):
    b = pad16(b"KKUET-TIME-v1") + wit.id + req_id + nonce + struct.pack(">Q", utc); return b + wit.sk.sign(b)
def time_ok(st, wit_ids, req_id, nonce):
    if len(st) != 168 or st[:16] != pad16(b"KKUET-TIME-v1"): return None
    wid = st[16:48]
    if wid not in wit_ids or st[48:80] != req_id or st[80:96] != nonce or not strict_ok(r3.KEYS[wid], st[:104], st[104:]): return None
    return wid, struct.unpack(">Q", st[96:104])[0]
WIDS = [NB.id, NC.id, ND.id, NE.id]; NONCE = bytes(range(16)); REAL = NA_ + 10 * 86400
def q(clock, vals, wits=(NB, NC, ND, NE)):
    return clock.on_quorum([p for p in (time_ok(time_stmt(w, NA.id, NONCE, v), WIDS, NA.id, NONCE) for w, v in zip(wits, vals)) if p])
c_exp = CERT[NB.id]                                                     # caduca en NA_; la hora real es NA_ + 10 dias
RES[G] = dict(parametros=dict(SKEW_s=SKEW, T_SYNC_MAX_s=T_SYNC_MAX, FLOOR_MARGIN_s=FLOOR_MARGIN, quorum_de_hora="2f+1 declaraciones; se toma la (f+1)-esima menor",
    hora_real=REAL, not_after=NA_, rtc_atrasado=NOW), vector=dict(declaracion_de_hora_de_B=hx(time_stmt(NB, NA.id, NONCE, REAL)), len_declaracion=168), pruebas=[])
T(G, "T-01", "Reproducir el problema", "certificado caducado hace 10 dias; el reloj local va 2 anos atrasado", "validador de la ronda 5 con la hora local", "OK", r5.validate(c_exp, CH, ROOTS, NOW),
  dem="PROBLEMA REPRODUCIDO: con el reloj atrasado, la ronda 5 acepta un certificado caducado.")
ck = Clock(NOW); st = mkstore(ck)
T(G, "T-02", "Nodo aislado con reloj atrasado", "sin testigos; cota inferior < Not_After", "mismo certificado con las reglas nuevas", "OK", validate6(c_exp, CH, ck, st),
  dem="RIESGO ABIERTO: sin ninguna fuente de hora autenticada, un nodo no puede saber que el certificado caduco.")
T(G, "T-03", "Hora por quorum", "4 testigos honestos declaran la hora real", "mismo certificado", "SYNCED|C17 caducado (cota inferior)", q(ck, [REAL, REAL + 1, REAL + 2, REAL + 3]) + "|" + validate6(c_exp, CH, ck, st))
ck = Clock(NOW); st = mkstore(ck)
T(G, "T-04", "Un testigo miente hacia el pasado", "B declara la hora atrasada; C, D y E la real", "mismo certificado", "SYNCED|C17 caducado (cota inferior)", q(ck, [NOW, REAL, REAL + 2, REAL + 5]) + "|" + validate6(c_exp, CH, ck, st))
ck = Clock(NOW); st = mkstore(ck); c_long = mkcert(NB, na=NA_ + 5 * 31536000, serial=2102)
T(G, "T-05", "Un testigo miente hacia el futuro", "E declara 10 anos de adelanto", "certificado valido durante 5 anos mas", "SYNCED|OK; hora estimada = real + 1: True",
  q(ck, [REAL, REAL + 1, REAL + 3, REAL + 10 * 31536000]) + "|" + validate6(c_long, CH, ck, st) + "; hora estimada = real + 1: %s" % (ck.now() == REAL + 1),
  dem="Un solo testigo no puede adelantar ni atrasar la hora: la (f+1)-esima menor queda entre dos valores honestos.")
ck = Clock(NOW); st = mkstore(ck)
T(G, "T-06", "Dos testigos mienten", "B y C declaran la hora atrasada (mas de f)", "certificado caducado", "SYNCED|OK", q(ck, [NOW, NOW, REAL, REAL]) + "|" + validate6(c_exp, CH, ck, st),
  dem="RIESGO ABIERTO: fuera del modelo (2 bizantinos con f=1) la hora queda envenenada y el caducado se acepta.")
ck = Clock(NOW)
T(G, "T-07", "Declaraciones insuficientes", "solo responden 2 testigos", "ninguno", "insuficiente: 2 de 3 declaraciones; estado UNSYNCED", q(ck, [REAL, REAL], (NB, NC)) + "; estado " + ck.state)
ck = Clock(NOW); st = mkstore(ck); a1 = st.accept(srl(INTER, 2, REAL, REAL + 7 * 86400, []))
T(G, "T-08", "La fecha de emision de una lista de revocacion sube la cota", "nodo aislado, reloj atrasado, sin testigos", "le llega una SRL firmada por la CA con fecha real", "OK|C17 caducado (cota inferior)", a1 + "|" + validate6(c_exp, CH, ck, st),
  dem="Un objeto firmado por la CA con su fecha de emision prueba que la hora real es al menos esa.")
ck = Clock(NA_ + 5 * 31536000, floor=NOW); st = Store(ck); st.d = mkstore(Clock(NOW)).d; c_ok = mkcert(NB, serial=2103)
v1 = validate6(c_ok, CH, ck, st); f1 = ck.floor; ck.on_quorum([(w, NOW + 50) for w in WIDS[:3]]); v2 = validate6(c_ok, CH, ck, st)
T(G, "T-09", "Reloj local adelantado a mano", "RTC 5 anos en el futuro; certificado valido", "validacion; despues llega hora por quorum", "C17 caducado|cota sin cambios: True|OK", "%s|cota sin cambios: %s|%s" % (v1, f1 == NOW, v2),
  dem="Un RTC adelantado solo causa denegacion temporal: no se persiste y el quorum lo corrige.")
ck = Clock(NOW, floor=NOW); ck.on_quorum([(w, NOW - 5000) for w in WIDS[:3]])
T(G, "T-10", "La cota nunca baja", "cota = t0", "el quorum declara t0 - 5000", "cota = t0: True; hora = t0: True", "cota = t0: %s; hora = t0: %s" % (ck.floor == NOW, ck.now() == NOW))
bad = [time_stmt(NM, NA.id, NONCE, REAL), time_stmt(NB, NA.id, b"\x99" * 16, REAL), time_stmt(NB, NC.id, NONCE, REAL), time_stmt(NB, NA.id, NONCE, REAL)[:-1] + b"\x00"]
T(G, "T-11", "Declaraciones de hora invalidas", "firmada por quien no es testigo; otro nonce; otro solicitante; firma rota", "ninguno", "aceptadas: 0 de 4", "aceptadas: %d de 4" % sum(time_ok(b, WIDS, NA.id, NONCE) is not None for b in bad))
ck = Clock(NOW); ck.on_quorum([(w, NOW) for w in WIDS[:3]]); ck.advance(T_SYNC_MAX); s1 = ck.state; ck.advance(1)
T(G, "T-12", "Caducidad de la sincronizacion", "SYNCED", "pasan 24 h sin nuevo quorum; un segundo mas", "SYNCED|HOLDOVER; la hora sigue avanzando: True", "%s|%s; la hora sigue avanzando: %s" % (s1, ck.state, ck.now() == NOW + T_SYNC_MAX + 1))
ck = Clock(NOW, floor=NOW); st = mkstore(ck); f0 = ck.floor; vp = validate6(mkcert(NB, nb=NOW - 10, na=NA_ + 9 * 31536000, serial=2104), CH, ck, st)
T(G, "T-13", "Not_Before no es fuente de hora", "certificado valido", "se valida un certificado; la cota no debe moverse", "OK; cota sin cambios: True", "%s; cota sin cambios: %s" % (vp, ck.floor == f0),
  dem="Solo las SRL y el quorum mueven la cota. Rectifica la auditoria inicial, donde propuse usar Not_Before: una CA puede emitir certificados posfechados.")

# ============================================================ G_S: revocacion
G = "S_revocacion"
DEM[G] = "El analizador y el almacen de referencia aceptan o rechazan asi, con firmas reales y verificacion estricta."
NODEM[G] = "No hay distribucion real por la red ni persistencia real del almacen."
S_REV_B = srl(INTER, 5, NOW - 100, FAR, [SER[NB], 9999])
RES[G] = dict(parametros=dict(SRL_GRACE_s=SRL_GRACE, modo="estricto: sin lista vigente del emisor no se valida"), vector=dict(srl_intermedia_n1_vacia=hx(S_INT1), srl_raiz_n1_vacia=hx(S_ROOT1), srl_intermedia_n5_revoca_B=hx(S_REV_B), len_srl_vacia=len(S_INT1), len_srl_2_series=len(S_REV_B)), pruebas=[])
ck = Clock(NOW)
T(G, "S-01", "Reproducir el problema", "el certificado de B ha sido revocado por la CA", "validador de la ronda 5", "OK", r5.validate(CERT[NB.id], CH, ROOTS, NOW), dem="PROBLEMA REPRODUCIDO: la ronda 5 no tiene revocacion y acepta el certificado.")
anc = r5.Anchor(); st = mkstore(ck, anchor=anc); ck.advance(700); n0 = anc.count; a = st.accept(S_REV_B)
T(G, "S-02", "Lista valida", "almacen con la lista 1", "llega la lista 5, que revoca la serie 2002", "OK|C23 revocado|OK", a + "|" + validate6(CERT[NB.id], CH, ck, st) + "|" + validate6(CERT[NA.id], CH, ck, st))
T(G, "S-03", "Cambio critico", "politica de anclas de la ronda 5", "la misma aceptacion", "anclas nuevas: 1", "anclas nuevas: %d" % (anc.count - n0), nodem="El ancla es un contador simulado. Han pasado 700 s desde la carga inicial, mas que el intervalo minimo de 10 min.")
T(G, "S-04", "Rollback de la lista", "almacen con la lista 5", "un vecino entrega la lista 4, sin revocaciones", "S05 numero no creciente", st.accept(srl(INTER, 4, NOW - 500, FAR, [])))
b = bytearray(S_REV_B); b[45] ^= 1
T(G, "S-05", "Lista alterada o de otro firmante", "lista 5", "un bit cambiado; firmada por una CA ajena con el identificador de la intermedia", "S03 firma|S03 firma", srl_parse(bytes(b)) + "|" + srl_parse(srl(INTER, 6, NOW, FAR, [], signer=ROGUE)))
T(G, "S-06", "Codificacion no canonica", "series", "desordenadas; repetidas; con un byte sobrante", "S02 series no ordenadas o repetidas|S02 series no ordenadas o repetidas|S01 formato",
  srl_parse(srl(INTER, 6, NOW, FAR, [5, 3], sort=False)) + "|" + srl_parse(srl(INTER, 6, NOW, FAR, [3, 3], sort=False)) + "|" + srl_parse(S_REV_B + b"\x00"))
ck2 = Clock(NOW); e_ = Store(ck2); e_.accept(S_ROOT1)
T(G, "S-07", "Sin lista del emisor", "almacen sin lista de la intermedia", "handshake", "C24 sin lista de revocacion vigente del emisor (sin lista)", validate6(CERT[NA.id], CH, ck2, e_))
ck2 = Clock(NOW); st2 = Store(ck2); st2.accept(S_ROOT1); st2.accept(srl(INTER, 1, NOW - 1000, NOW + 100, [])); ck2.advance(100 + SRL_GRACE); g1 = validate6(CERT[NA.id], CH, ck2, st2); ck2.advance(1)
T(G, "S-08", "Lista caducada", "Next_Update superado", "justo en el limite de la gracia de 24 h; un segundo despues", "OK|C24 sin lista de revocacion vigente del emisor (caducada)", g1 + "|" + validate6(CERT[NA.id], CH, ck2, st2),
  dem="Decision de diseno: tras la gracia no se aceptan handshakes nuevos. En una particion larga los enlaces dejan de poder renovarse.")
ck2 = Clock(NOW); st2 = mkstore(ck2); st2.accept(srl(ROOT, 2, NOW - 50, FAR, [2]))
T(G, "S-09", "CA intermedia revocada", "la raiz revoca la serie 2 (la intermedia)", "certificado de A", "C23 emisor revocado", validate6(CERT[NA.id], CH, ck2, st2))
T(G, "S-10", "Dos listas con el mismo numero", "almacen con la lista 5", "otra lista 5 con contenido distinto", "S06 EQUIVOCACION de la CA", st.accept(srl(INTER, 5, NOW - 100, FAR, [])))
ck2 = Clock(NOW); ck2.on_quorum([(w, NOW) for w in WIDS[:3]]); st2 = mkstore(ck2)
T(G, "S-11", "Lista fechada en el futuro", "nodo sincronizado", "lista con fecha de emision 1 ano por delante", "S07 emitida en el futuro; cota sin cambios: True", "%s; cota sin cambios: %s" % (st2.accept(srl(INTER, 9, NOW + 31536000, FAR + 31536000, [])), ck2.floor == NOW - FLOOR_MARGIN))
def signers_ok(upd, clock, store, certs=CERT):
    for b_, _ in upd[3]:
        v = validate6(certs[b_[:32]], CH, clock, store)
        if v != "OK": return "R8 firmante %s: %s" % (NAMES[b_[:32]], v)
    return "OK"
u_ab = r3.append(NA, (NA.id, r3.E0, r3.Q0, []), NB.id, r3.L_AB, 0, 0, 200); u_bc = r3.append(NB, u_ab, NC.id, r3.L_BC, 0, 200, 400)
T(G, "S-12", "Anuncio de ruta con un firmante revocado", "cadena A-B-C; B revocado", "C recibe el anuncio", "R8 firmante B: C23 revocado", signers_ok(u_bc, ck, st))

# ============================================================ G_N: autorizacion de vecinos
G = "N_vecinos"
DEM[G] = "Las reglas L07 y R22 de referencia dan ese veredicto sobre certificados y anuncios firmados reales."
NODEM[G] = "No dice nada sobre el proceso de emision de la CA, que es quien decide las listas."
def neigh(cert):
    d = r5.parse(cert); return None if 1 not in d["ext"] else {d["ext"][1][i:i + 32] for i in range(0, len(d["ext"][1]), 32)}
def l07(mine, theirs):
    a, b = neigh(mine), neigh(theirs); pm, pt = r5.parse(mine), r5.parse(theirs)
    if a is None or b is None: return "L07 certificado sin lista de vecinos"
    if pt["subject"] not in a or pm["subject"] not in b: return "L07 vecino no autorizado"
    return "OK"
def r22(upd, me_id, certs=CERT):
    ids = [b_[:32] for b_, _ in upd[3]] + [me_id]
    for x, y in zip(ids, ids[1:]):
        if l07(certs[x], certs[y]) != "OK": return "R22 adyacencia no autorizada: %s-%s" % (NAMES[x], NAMES[y])
    return "OK"
L_DE, L_EC = r3.quick_lsid(ND, NE, "DE falso"), r3.quick_lsid(NE, NC, "EC")
fake = r3.append(NE, r3.append(ND, (ND.id, r3.E0, r3.Q0, []), NE.id, L_DE, 0, 0, 1), NC.id, L_EC, 0, 1, 100)
RC = r3.Receiver(NC.id); RC.links = {NE.id: (L_EC, 100)}
RES[G] = dict(topologia_autorizada={n.name: [x.name for x in v] for n, v in ADJ.items()}, vector=dict(cert_A_con_lista=hx(CERT[NA.id]), len_cert_A=len(CERT[NA.id])), pruebas=[])
T(G, "N-01", "Reproducir el problema", "D y E coludidos, sin enlace autorizado entre ellos, declaran un enlace de coste 1", "C recibe el anuncio con las reglas de la ronda 5", "aceptado, metrica=101", RC.rx(r3.encode(fake), NE.id, 0),
  dem="PROBLEMA REPRODUCIDO: sin autorizacion de vecinos, el enlace inventado se acepta.")
T(G, "N-02", "El mismo anuncio con R22", "los certificados de D y E no se nombran mutuamente", "C aplica R22", "R22 adyacencia no autorizada: D-E", r22(fake, NC.id))
T(G, "N-03", "Cadena legitima", "A-B-C con adyacencias autorizadas", "C aplica R22", "OK", r22(u_bc, NC.id))
lie = r3.append(NB, r3.append(NA, (NA.id, r3.E0, r3.Q0, []), NB.id, r3.L_AB, 0, 0, 1), NC.id, r3.L_BC, 0, 1, 1)
T(G, "N-04", "Vecinos autorizados que mienten sobre el coste", "A y B coludidos, con enlace autorizado, declaran coste 1", "C aplica R22", "OK", r22(lie, NC.id),
  dem="RIESGO ABIERTO: la lista limita QUE enlaces pueden declararse, no lo que se dice de ellos.")
T(G, "N-05", "Handshake entre vecinos autorizados y no autorizados", "certificados con lista", "A con B; A con C; A con M", "OK|L07 vecino no autorizado|L07 vecino no autorizado", "|".join(l07(CERT[NA.id], CERT[x.id]) for x in (NB, NC, NM)))
one = mkcert(NA, neigh=[NB, NC], serial=2201)
T(G, "N-06", "Autorizacion unilateral", "el certificado de A nombra a C; el de C no nombra a A", "handshake A-C", "L07 vecino no autorizado", l07(one, CERT[NC.id]))
T(G, "N-07", "Certificado sin lista en modo estricto", "B presenta un certificado sin la extension", "handshake A-B", "L07 certificado sin lista de vecinos", l07(CERT[NA.id], mkcert(NB, with_list=False, serial=2202)))

# ============================================================ Peer: handshake v2 completo, registros y envoltorio de control
def pre(t, body): return bytes([t]) + struct.pack(">H", len(body)) + body
def unpre(rec, t): return rec[3:] if rec is not None and len(rec) >= 3 and rec[0] == t and struct.unpack(">H", rec[1:3])[0] == len(rec) - 3 else None
M_TIME_REQ, M_TIME_RESP, M_SRL_ADV, M_SRL_REQ, M_SRL_DATA, M_ROUTE, M_ROUTE_RES, M_CKPT, M_RECEIPT = 0x20, 0x21, 0x30, 0x31, 0x32, 0x40, 0x41, 0x50, 0x51
class Peer:
    def __init__(s, node, clock, store, port, boot, rnd, cert=None, local_cost=250):
        s.node = node; s.chain = [cert or CERT[node.id], c_int, c_root]; s.clock = clock; s.store = store; s.port = port; s.boot = boot
        s.eph = rnd(32); s.nonce = rnd(16); s.cost = local_cost; s.errors = {}; s.peer = None
    def hello(s, role):
        s.role = role; s.h = r5.hello2(1 if role == "I" else 2, s.port, s.node.id, s.boot, s.nonce, r3.xpub(s.eph), r5.cert_hash(s.chain[0])); return pre(s.h[0], s.h)
    def on_hello(s, rec):
        b = unpre(rec, 2 if s.role == "I" else 1)
        if b is None or len(b) != 128: return "L04 registro K-HELLO"
        if b[1] != 4: return "L04 version"
        if b[124:128] != b"\x00" * 4: return "L04 campo reservado"
        if (s.role == "I") != (s.node.id < b[4:36]): return "L04 rol incorrecto para los Switch_ID"
        s.ph = b; hi, hr = (s.h, b) if s.role == "I" else (b, s.h)
        s.TH = H(b"KKUET-LINK-TH-v2" + hi + hr); dh = X25519PrivateKey.from_private_bytes(s.eph).exchange(X25519PublicKey.from_public_bytes(b[60:92]))
        if dh == b"\x00" * 32: return "L08 efimera"
        s.prk = HM(s.TH, dh); k = lambda l: r5.ex32(s.prk, l)
        s.k = dict(i2r=k(b"KKUET-LINK enc i2r"), r2i=k(b"KKUET-LINK enc r2i"), conf=k(b"KKUET-LINK confirm"), tok_i2r=k(b"KKUET-LINK tok i2r"), tok_r2i=k(b"KKUET-LINK tok r2i"),
                   ack_i2r=k(b"KKUET-LINK ack i2r"), ack_r2i=k(b"KKUET-LINK ack r2i"))
        s.lsid = H(pad16(b"KKUET-LSID-v3") + s.TH)[:16]; return "OK"
    def certs(s): return pre(3, bytes([len(s.chain)]) + b"".join(struct.pack(">H", len(c)) + c for c in s.chain))
    def on_certs(s, rec):
        b = unpre(rec, 3)
        if not b: return "L01 registro de certificados"
        pc = []; p = 1
        for _ in range(b[0]):
            if p + 2 > len(b): return "L01 registro de certificados"
            l = struct.unpack(">H", b[p:p + 2])[0]
            if p + 2 + l > len(b): return "L01 registro de certificados"
            pc.append(b[p + 2:p + 2 + l]); p += 2 + l
        if not pc or p != len(b): return "L01 registro de certificados"
        v = validate6(pc[0], pc[1:] + s.chain[1:], s.clock, s.store)
        if v != "OK": return "certificado: " + v
        if r5.cert_hash(pc[0]) != s.ph[92:124]: return "L02 Cert_Hash"
        s.peer = r5.parse(pc[0]); s.peer_chain = pc
        if s.peer["subject"] != s.ph[4:36]: return "L03 Switch_ID"
        v = l07(s.chain[0], pc[0])
        return v
    def auth(s): return pre(4, s.node.sk.sign(pad16(b"KKUET-LINK-AU-" + s.role.encode()) + s.TH))
    def on_auth(s, rec):
        b = unpre(rec, 4); o = b"R" if s.role == "I" else b"I"
        return "OK" if b is not None and len(b) == 64 and strict_ok(s.peer["pk"], pad16(b"KKUET-LINK-AU-" + o) + s.TH, b) else "L05 firma AUTH"
    def confirm(s): return pre(5, HM(s.k["conf"], s.role.encode() + s.TH))
    def on_confirm(s, rec):
        b = unpre(rec, 5); o = b"R" if s.role == "I" else b"I"
        if b is None or not hmac.compare_digest(b, HM(s.k["conf"], o + s.TH)): return "L06 CONFIRM"
        s.txk = s.k["i2r" if s.role == "I" else "r2i"]; s.rx = r5.HopRx(s.k["r2i" if s.role == "I" else "i2r"]); s.txp = 0; s.txc = 0; return "OK"
    def send(s, ftype, pt):
        f = r5.seal(s.txk, ftype, s.txp, s.txc, pt); s.txc += 1; return f
    def rekey(s): s.txk = r5.ratchet(s.txk); s.txp += 1; s.txc = 0
    def recv(s, f, now=0):
        r = s.rx.rx(f, now)
        if r != "OK": s.errors[r] = s.errors.get(r, 0) + 1; return r, None, None
        return "OK", f[0], ChaCha20Poly1305(s.rx.keys[f[1]]).decrypt(b"\x00" * 4 + f[4:12], f[12:], f[:12])
    def recheck(s):
        v = validate6(s.peer_chain[0], s.peer_chain[1:] + s.chain[1:], s.clock, s.store)
        return "sesion mantenida" if v == "OK" else "sesion cerrada: " + v
def handshake(a, b, tamper=None):
    """a iniciador, b respondedor, en memoria. tamper: {paso: funcion(registro) -> registro}."""
    tamper = tamper or {}; t = lambda k, r: tamper[k](r) if k in tamper else r
    ra = t("hello_i", a.hello("I")); rb = t("hello_r", b.hello("R"))
    for who, fn, rec in ((b, b.on_hello, ra), (a, a.on_hello, rb), (b, b.on_certs, t("certs_i", a.certs())), (a, a.on_certs, t("certs_r", b.certs()))):
        v = fn(rec)
        if v != "OK": return "%s rechaza: %s" % (who.node.name, v)
    for who, fn, rec in ((b, b.on_auth, t("auth_i", a.auth())), (a, a.on_auth, t("auth_r", b.auth())), (b, b.on_confirm, t("conf_i", a.confirm())), (a, a.on_confirm, t("conf_r", b.confirm()))):
        v = fn(rec)
        if v != "OK": return "%s rechaza: %s" % (who.node.name, v)
    return "OK"
def mkpeer(node, seed, port=1, boot=41, cert=None, extra=(), rtc=NOW):
    ck = Clock(rtc); return Peer(node, ck, mkstore(ck, extra), port, boot, random.Random(seed).randbytes, cert=cert)
def flipb(r, i): b = bytearray(r); b[i] ^= 1; return bytes(b)

# ============================================================ G_I: integracion Python-Python
G = "I_integracion"
DEM[G] = "Dos instancias de la referencia Python completan (o rechazan) el intercambio byte a byte, con criptografia real."
NODEM[G] = "Es la misma implementacion en ambos lados: no dice nada sobre interoperabilidad."
A, B = mkpeer(NA, "A"), mkpeer(NB, "B", port=4, boot=17); hs = handshake(A, B)
RES[G] = dict(registros_previos={"0x01": "HELLO_I (128)", "0x02": "HELLO_R (128)", "0x03": "CERT_CHAIN: N (1) y N x [longitud (2) || certificado], propio primero", "0x04": "AUTH (64)", "0x05": "CONFIRM (32)"},
    formato_registro="Tipo (1) || Longitud (2, big-endian) || Cuerpo",
    mensajes_de_control={"0x20": "TIME_REQ: Nonce (16)", "0x21": "TIME_RESP: declaracion de hora (168)", "0x30": "SRL_ADVERT: Issuer_Key_ID (32) || SRL_Number (8)", "0x31": "SRL_REQ: Issuer_Key_ID (32)",
        "0x32": "SRL_DATA: lista completa", "0x40": "ROUTE_UPDATE: anuncio v3", "0x41": "ROUTE_RESULT: codigo (1) || metrica (2)", "0x50": "CKPT: checkpoint (124) || firma (64) || n (1) || f (1) || n x Witness_ID (32)", "0x51": "RECEIPT: recibo (237)"},
    formato_control="cuerpo de una trama 0x11: Tipo de mensaje (1) || Cuerpo; un mensaje por trama", pruebas=[])
T(G, "I-01", "Handshake v2 completo con CONFIRM", "A y B con certificados con lista, SRL vigentes", "ninguno", "OK; mismo LSID: True; claves cruzadas iguales: True",
  "%s; mismo LSID: %s; claves cruzadas iguales: %s" % (hs, A.lsid == B.lsid, A.txk == B.rx.keys[0] and B.txk == A.rx.keys[0]))
T(G, "I-02", "CONFIRM alterado", "handshake en curso", "un bit del CONFIRM del iniciador", "B rechaza: L06 CONFIRM", handshake(mkpeer(NA, "A"), mkpeer(NB, "B"), {"conf_i": lambda r: flipb(r, 10)}))
T(G, "I-03", "K-HELLO con version o reserva incorrectas", "handshake en curso", "version 3; byte reservado a 1", "B rechaza: L04 version|B rechaza: L04 campo reservado",
  handshake(mkpeer(NA, "A"), mkpeer(NB, "B"), {"hello_i": lambda r: r[:4] + b"\x03" + r[5:]}) + "|" + handshake(mkpeer(NA, "A"), mkpeer(NB, "B"), {"hello_i": lambda r: r[:-1] + b"\x01"}))
T(G, "I-04", "Registro previo mal formado", "handshake en curso", "longitud declarada distinta de la real en CERT_CHAIN", "B rechaza: L01 registro de certificados", handshake(mkpeer(NA, "A"), mkpeer(NB, "B"), {"certs_i": lambda r: r[:1] + b"\x00\x05" + r[3:]}))
T(G, "I-05", "Par revocado antes del handshake", "B tiene la lista 5, que revoca... a B; A tiene la lista 5", "handshake", "A rechaza: certificado: C23 revocado", handshake(mkpeer(NA, "A", extra=[S_REV_B]), mkpeer(NB, "B")))
T(G, "I-06", "Vecino no autorizado", "M con certificado valido y lista vacia", "M inicia un handshake con B", "B rechaza: L07 vecino no autorizado", handshake(mkpeer(NM, "M"), mkpeer(NB, "B")))
f = A.send(0x11, bytes([M_ROUTE]) + r3.encode(r3.append(NA, (NA.id, r3.E0, r3.Q0, []), NB.id, A.lsid, 0, 0, 200))); r_, ft, pt = B.recv(f)
RB = r3.Receiver(NB.id); RB.links = {NA.id: (B.lsid, 250)}
T(G, "I-07", "Anuncio de ruta dentro de una trama de control", "sesion establecida; el anuncio lleva el LSID de la sesion viva", "A envia ROUTE_UPDATE", "OK; tipo 0x40; aceptado, metrica=250", "%s; tipo 0x%02x; %s" % (r_, pt[0], RB.rx(pt[1:], NA.id, 0)))
wit = r5.Wit(NB); ids = [NB.id, NC.id, ND.id, NE.id]; body, sig = r5.ckpt(NA, 41, 1, 0, H(b"estado"), r5.wset_hash(4, 1, ids))
f = A.send(0x11, bytes([M_CKPT]) + body + sig + bytes([4, 1]) + b"".join(ids)); _, _, pt = B.recv(f)
rc = wit.accept(pt[1:125], pt[125:189], pt[189], pt[190], [pt[191 + 32 * i:223 + 32 * i] for i in range(pt[189])]); f2 = B.send(0x11, bytes([M_RECEIPT]) + rc); _, _, pt2 = A.recv(f2)
T(G, "I-08", "Checkpoint y recibo dentro de tramas de control", "sesion establecida; B es testigo de A", "A envia CKPT; B responde RECEIPT", "recibo valido de B", r5.rc_check(pt2[1:], body, ids))
f = A.send(0x11, bytes([M_TIME_REQ]) + NONCE); _, _, pt = B.recv(f); f2 = B.send(0x11, bytes([M_TIME_RESP]) + time_stmt(NB, NA.id, pt[1:17], B.clock.now())); _, _, pt2 = A.recv(f2)
T(G, "I-09", "Hora dentro de tramas de control", "sesion establecida", "A envia TIME_REQ; B responde", "declaracion valida: True", "declaracion valida: %s" % (time_ok(pt2[1:], WIDS, NA.id, NONCE) is not None))
B.store.accept(srl(INTER, 6, NOW, FAR, [SER[NA]]))
T(G, "I-10", "Revocacion con la sesion activa", "sesion A-B establecida", "B recibe una lista que revoca a A y revalida a sus pares", "sesion cerrada: C23 revocado", B.recheck())

# ============================================================ G_X: interoperabilidad con la implementacion Go
G = "X_interoperabilidad"
DEM[G] = "Dos programas distintos (Python con OpenSSL, Go con su biblioteca nativa) producen los mismos bytes o completan el intercambio por tuberias."
NODEM[G] = "Ambos los escribio el mismo autor: NO es una implementacion independiente. Tuberias locales, no un enlace. Go no aplica la verificacion estricta de Ed25519 ni el modelo de reloj."
BIN = os.environ.get("KKUET_GO_PEER", os.path.join(os.path.dirname(os.path.abspath(__file__)), "gopeer", "kkuetpeer"))
HAVE = os.path.exists(BIN)
RES[G] = dict(binario=("presente" if HAVE else "AUSENTE: grupo no ejecutado"), go="codigo en gopeer/main.go", pruebas=[])
class Go:
    def __init__(s, role, node, cert=None, srls=None, cost=250, port=4, boot=17):
        cfg = dict(Role=role, Seed=hx(node.seed), Chain=[hx(c) for c in [cert or CERT[node.id], c_int, c_root]], Roots=[hx(ROOT.kid)], Srls=[hx(x) for x in (srls or [S_ROOT1, S_INT1])], Now=NOW, Port=port, Boot=boot, LocalCost=cost)
        s.f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False); json.dump(cfg, s.f); s.f.close()
        s.p = subprocess.Popen([BIN, "peer", s.f.name], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    def send(s, b):
        try: s.p.stdin.write(struct.pack(">I", len(b)) + b); s.p.stdin.flush()
        except BrokenPipeError: pass
    def recv(s):
        h = s.p.stdout.read(4)
        if len(h) < 4: return None
        return s.p.stdout.read(struct.unpack(">I", h)[0])
    def close(s):
        try: s.p.stdin.close()
        except Exception: pass
        err = s.p.stderr.read().decode(); s.p.wait(); os.unlink(s.f.name)
        return json.loads(err.strip().splitlines()[-1])
def hs_go(py, go, role, tamper=None, ignore=False):
    """Handshake Python <-> Go. Devuelve el veredicto de Python, o 'Go cerro' si Go corto."""
    tamper = tamper or {}; t = lambda k, r: tamper[k](r) if k in tamper else r
    steps = [("hello", py.hello, py.on_hello), ("certs", py.certs, py.on_certs), ("auth", py.auth, py.on_auth), ("conf", py.confirm, py.on_confirm)]
    for name, mk, on in steps:
        if role == "I":
            go.send(t(name, mk(role) if name == "hello" else mk())); rec = go.recv()
            if rec is None: return "Go cerro"
            v = on(rec)
        else:
            mine = mk(role) if name == "hello" else None; rec = go.recv()
            if rec is None: return "Go cerro"
            v = on(rec); go.send(t(name, mine if name == "hello" else mk()) if (v == "OK" or ignore) else b"")
        if v != "OK" and not ignore: return "Python rechaza: " + v
    return "OK"
if HAVE:
    # X-01: vectores deterministas recalculados por Go
    VA, VB = mkpeer(NA, "vec A"), mkpeer(NB, "vec B", port=4, boot=17); handshake(VA, VB)
    f0 = r5.seal(VA.k["i2r"], 0x10, 0, 0, b"KKUET R6 frame 0"); k1 = r5.ratchet(VA.k["i2r"]); f1 = r5.seal(k1, 0x10, 1, 0, b"KKUET R6 frame, phase 1")
    wv = r5.Wit(NB); bodyv, sigv = r5.ckpt(NA, 41, 1, 0, H(b"estado"), r5.wset_hash(4, 1, ids)); rcv = wv.accept(bodyv, sigv, 4, 1, ids)
    vin = dict(hello_i=hx(VA.h), hello_r=hx(VB.h), eph_i_priv=hx(VA.eph), eph_r_pub=hx(r3.xpub(VB.eph)), pt0="KKUET R6 frame 0", pt1="KKUET R6 frame, phase 1", now=NOW, roots=[hx(ROOT.kid)],
        chain=[hx(c_int), hx(c_root)], certs=[hx(CERT[NA.id]), hx(CERT[NB.id]), hx(flipb(CERT[NA.id], 150))], srl=hx(S_REV_B), srl_issuer_pk=hx(INTER.pk), srl_root=hx(S_ROOT1), srl_root_issuer_pk=hx(ROOT.pk), ckpt=hx(bodyv), receipt=hx(rcv), witness_pk=hx(NB.pk))
    tf = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False); json.dump(vin, tf); tf.close()
    gv = json.loads(subprocess.run([BIN, "vectors", tf.name], capture_output=True, text=True).stdout); os.unlink(tf.name)
    pv = dict(TH=hx(VA.TH), PRK=hx(VA.prk), k_enc_i2r=hx(VA.k["i2r"]), k_enc_r2i=hx(VA.k["r2i"]), k_conf=hx(VA.k["conf"]), k_tok_i2r=hx(VA.k["tok_i2r"]), k_ack_i2r=hx(VA.k["ack_i2r"]), LSID=hx(VA.lsid),
        confirm_i=hx(HM(VA.k["conf"], b"I" + VA.TH)), confirm_r=hx(HM(VA.k["conf"], b"R" + VA.TH)), k_enc_i2r_fase1=hx(k1), trama_fase0_ctr0=hx(f0), trama_fase1_ctr0=hx(f1),
        cert_hash=[hx(r5.cert_hash(CERT[NA.id])), hx(r5.cert_hash(CERT[NB.id])), hx(r5.cert_hash(flipb(CERT[NA.id], 150)))], cert_valid=["OK", "C23 revocado", "C19 firma"],
        checkpoint_id=hx(r5.ck_id(bodyv)), receipt_ok=True, srl="OK numero 5, 2 series")
    diff = [k for k in pv if gv.get(k) != pv[k]]
    RES[G]["vector_r6"] = dict(entrada=vin, python=pv, go=gv)
    T(G, "X-01", "Vectores recalculados por Go", "entradas deterministas del handshake v2, tramas, certificados, SRL, checkpoint y recibo", "ninguno", "campos iguales: 18 de 18; distintos: []", "campos iguales: %d de %d; distintos: %s" % (len(pv) - len(diff), len(pv), diff))
    # X-02..: sesion viva Python(A, iniciador) <-> Go(B, respondedor) con efimeras aleatorias en Go
    py = mkpeer(NA, "interop A"); go = Go("R", NB); v = hs_go(py, go, "I")
    go.send(py.send(0x10, b"ping de A")); r_, ft, pt = py.recv(go.recv())
    T(G, "X-02", "Handshake y eco, Python iniciador y Go respondedor", "Go genera su efimera y su nonce con su propio generador", "trama de datos 'ping de A'", "OK|OK; eco: echo:ping de A", "%s|%s; eco: %s" % (v, r_, pt.decode()))
    py.rekey(); go.send(py.send(0x10, b"fase 1")); r_, ft, pt = py.recv(go.recv(), 5)
    T(G, "X-03", "Cambio de fase entre implementaciones", "fase 0 en ambos sentidos", "Python pasa a fase 1; Go responde en fase 1", "OK; eco: echo:fase 1; fase de recepcion en Python: 1", "%s; eco: %s; fase de recepcion en Python: %d" % (r_, pt.decode(), py.rx.cur))
    go.send(py.send(0x11, bytes([M_SRL_DATA]) + srl(INTER, 2, NOW, FAR, [9999]))); r_, ft, pt = py.recv(go.recv())
    T(G, "X-04", "Lista de revocacion por trama de control", "Go tiene la lista 1 de la intermedia", "Python envia la lista 2", "OK; SRL_ADVERT del emisor correcto: True; numero 2", "%s; SRL_ADVERT del emisor correcto: %s; numero %d" % (r_, pt[0] == M_SRL_ADV and pt[1:33] == INTER.kid, struct.unpack(">Q", pt[33:41])[0]))
    go.send(py.send(0x11, bytes([M_ROUTE]) + r3.encode(r3.append(NA, (NA.id, r3.E0, r3.Q0, []), NB.id, py.lsid, 0, 0, 200)))); _, _, p1 = py.recv(go.recv())
    go.send(py.send(0x11, bytes([M_ROUTE]) + r3.encode(r3.append(NA, (NA.id, r3.E0, r3.Q0, []), NB.id, b"\x00" * 16, 0, 0, 200)))); _, _, p2 = py.recv(go.recv())
    T(G, "X-05", "Anuncio de ruta verificado por Go", "anuncio v3 de un bloque firmado por Python con el LSID de la sesion viva; otro con LSID a cero", "ROUTE_UPDATE", "codigo 0, metrica 250|codigo 12, metrica 65535",
      "codigo %d, metrica %d|codigo %d, metrica %d" % (p1[1], struct.unpack(">H", p1[2:4])[0], p2[1], struct.unpack(">H", p2[2:4])[0]))
    go.send(py.send(0x11, bytes([M_TIME_REQ]) + NONCE)); _, _, pt = py.recv(go.recv())
    T(G, "X-06", "Declaracion de hora firmada por Go", "sesion viva", "TIME_REQ", "declaracion valida y hora = configurada: True", "declaracion valida y hora = configurada: %s" % (time_ok(pt[1:], WIDS, NA.id, NONCE) == (NB.id, NOW)))
    good = py.send(0x10, b"una vez"); go.send(good); py.recv(go.recv()); go.send(good); go.send(flipb(py.send(0x10, b"rota"), 20)); go.send(py.send(0x11, b"\x7e")); sm = go.close()
    T(G, "X-07", "Tramas invalidas hacia Go", "sesion viva", "una trama repetida; una con un bit cambiado; un mensaje de control de tipo desconocido", "E_REPLAY_DUP=1, E_TAG=1, M01=1; LSID igual en ambos: True",
      "E_REPLAY_DUP=%d, E_TAG=%d, M01=%d; LSID igual en ambos: %s" % (sm["errores"].get("E_REPLAY_DUP", 0), sm["errores"].get("E_TAG", 0), sm["errores"].get("M01 tipo de mensaje desconocido", 0), sm.get("LSID") == hx(py.lsid)))
    py = mkpeer(NB, "interop B", port=4, boot=17); go = Go("I", NA, port=1, boot=41); v = hs_go(py, go, "R"); go.send(py.send(0x10, b"hola desde B")); r_, ft, pt = py.recv(go.recv()); sm = go.close()
    T(G, "X-08", "Roles invertidos: Go iniciador y Python respondedor", "Go actua como A", "handshake y trama de datos", "OK|OK; eco: echo:hola desde B; Go: OK", "%s|%s; eco: %s; Go: %s" % (v, r_, pt.decode(), sm["handshake"]))
    py = mkpeer(NA, "interop A2"); go = Go("R", NB, srls=[S_ROOT1, srl(INTER, 7, NOW - 10, FAR, [SER[NA]])]); v = hs_go(py, go, "I", ignore=True); sm = go.close()
    T(G, "X-09", "Go rechaza a un par revocado", "Go tiene una lista que revoca el certificado de A", "A inicia el handshake", "Go cerro; Go: certificado: C23 revocado", "%s; Go: %s" % (v, sm["handshake"]))
    py = mkpeer(NM, "interop M"); go = Go("R", NB); v = hs_go(py, go, "I", ignore=True); sm = go.close()
    T(G, "X-10", "Go rechaza a un vecino no autorizado", "M con certificado valido y lista vacia", "M inicia el handshake", "Go cerro; Go: L07 vecino no autorizado", "%s; Go: %s" % (v, sm["handshake"]))
    py = mkpeer(NA, "interop A3"); go = Go("R", NB); v = hs_go(py, go, "I", tamper={"conf": lambda r: flipb(r, 10)}); sm = go.close()
    T(G, "X-11", "Go rechaza un CONFIRM alterado", "handshake en curso", "un bit del CONFIRM de Python", "Go cerro; Go: L06 CONFIRM", "%s; Go: %s" % (v, sm["handshake"]))
    py = mkpeer(NA, "interop A4"); go = Go("R", NB); v = hs_go(py, go, "I"); go.send(py.send(0x11, bytes([M_SRL_DATA]) + srl(INTER, 3, NOW, FAR, [SER[NA]]))); gone = go.recv() is None; sm = go.close()
    T(G, "X-12", "Go cierra una sesion activa al conocer la revocacion", "sesion viva A-B", "llega a Go una lista que revoca a A", "OK; Go deja de responder: True; evento: sesion cerrada: C23 revocado", "%s; Go deja de responder: %s; evento: %s" % (v, gone, sm.get("eventos", ["?"])[-1]))
    py = mkpeer(NA, "interop A5", rtc=NA_ + 100); py.clock.floor = 0; go = Go("R", NB); v = hs_go(py, go, "I"); go.close()
    T(G, "X-13", "Python rechaza con su propio reloj", "el reloj de Python esta despues de Not_After", "handshake con Go", "Python rechaza: certificado: C17 caducado", v,
      nodem=NODEM[G] + " Las dos implementaciones usan horas distintas aqui: Go valida con su hora configurada.")

tot = sum(len(v["pruebas"]) for v in RES.values()); okc = sum(p["coincide"] for v in RES.values() for p in v["pruebas"])
RES["resumen"] = dict(pruebas_r6=tot, coinciden_con_lo_esperado=okc, por_grupo={k: "%d/%d" % (sum(p["coincide"] for p in v["pruebas"]), len(v["pruebas"])) for k, v in RES.items() if isinstance(v, dict) and "pruebas" in v},
    aviso="'Coincide' = el resultado es el que la especificacion predice, incluidos los casos en que predice que el ataque FUNCIONA.",
    resultados_anteriores=dict(ronda_5=dict(pruebas=r5.RES["resumen"]["pruebas_r5"], coinciden=r5.RES["resumen"]["coinciden_con_lo_esperado"]), ronda_4=r4.RES["resumen"]["por_grupo"]),
    historial_de_fallos_en_la_primera_ejecucion=[
        "T-03, T-04: prevision de texto erronea; tras el quorum la cota inferior ya supera Not_After y el rechazo sale por la cota, no por la hora estimada",
        "S-03: prevision erronea; olvide que el intervalo minimo de 10 min entre anclas deja pendiente el ancla de un cambio critico cercano a otro. La prueba ahora avanza el reloj 700 s",
        "S-05: el bit que altere caia en una serie y el analizador rechazaba antes por orden (S02); cambie el bit a un campo que solo afecta a la firma",
        "X-01: el vector de entrada no incluia la lista de revocacion de la raiz; Go respondia C24 para el certificado de A. Error del guion de prueba, no de Go",
        "X-11: HALLAZGO DE ESPECIFICACION. Go, como respondedor, enviaba su CONFIRM antes de verificar el del iniciador; la especificacion de la ronda 5 no fijaba el orden. Regla nueva: verificar lo recibido antes de enviar el siguiente mensaje. Go corregido"])
json.dump(RES, sys.stdout, indent=1, ensure_ascii=False)
