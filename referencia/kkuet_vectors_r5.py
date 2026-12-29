#!/usr/bin/env python3
"""KKUET R5 - correcciones de la ronda 4 y formatos binarios (KKUET_CERT, cifrado por salto).

Requiere en el mismo directorio: kkuet_vectors_r2.py (Ed25519 estricto, ventana anti-replay),
kkuet_vectors_r3.py (cadena de rutas v3) y kkuet_vectors_r4.py. Dependencia externa: cryptography.
Uso: python3 kkuet_vectors_r5.py > kkuet_vectors_r5.json

AVISO: todo es software. Fuentes de entropia, TPM, flash, relojes, enlaces y perdidas son SIMULADOS con
semillas explicitas. Las claves son vectores publicos de prueba. Nada de esto es una prueba de hardware.
"""
import contextlib, hashlib, hmac, io, json, math, random, struct, sys, warnings
with contextlib.redirect_stdout(io.StringIO()), warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import kkuet_vectors_r2 as r2
    import kkuet_vectors_r4 as r4
r3 = r4.r3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.exceptions import InvalidTag

H, HM, pad16, hx = r3.H, r3.HM, r3.pad16, r3.hx
NA, NB, NC, ND, NE, NM = r3.NA, r3.NB, r3.NC, r3.ND, r3.NE, r3.NM
NAMES = {n.id: n.name for n in (NA, NB, NC, ND, NE, NM)}
def strict_ok(pk, msg, sig): return r2.kkuet_verify(pk, msg, sig) == "OK"
RES = {}; DEM = {}; NODEM = {}
def T(g, tid, objetivo, estado, ataque, esperado, obtenido, dem=None, nodem=None):
    RES.setdefault(g, {"pruebas": []})["pruebas"].append(dict(id=tid, objetivo=objetivo, estado_inicial=estado,
        mensaje_o_ataque=ataque, resultado_esperado=esperado, resultado_obtenido=obtenido, coincide=(esperado == obtenido),
        demuestra=dem or DEM[g], no_demuestra=nodem or NODEM[g]))

# =====================================================================================================
# GA. Politica de anclas TPM
# =====================================================================================================
G = "GA_anclas"
DEM[G] = "La politica de referencia decide anclar o no en esos instantes simulados."
NODEM[G] = "No ejercita un TPM. El reloj es un entero."
T_ANCHOR, N_ANCHOR, T_ANCHOR_MIN = 86400, 64, 600
class Anchor:
    def __init__(s): s.last = 0; s.n = 0; s.pending = False; s.count = 0; s.dirty = False
    def _do(s, now): s.count += 1; s.last = now; s.n = 0; s.pending = False; s.dirty = False
    def write(s, now, critical=False):
        s.n += 1; s.dirty = True
        if critical or s.n >= N_ANCHOR:
            if now - s.last >= T_ANCHOR_MIN: s._do(now)
            else: s.pending = True
    def tick(s, now):
        if (s.pending and now - s.last >= T_ANCHOR_MIN) or (s.dirty and now - s.last >= T_ANCHOR): s._do(now)
RES[G] = dict(parametros=dict(T_ANCHOR_s=T_ANCHOR, N_ANCHOR_escrituras=N_ANCHOR, T_ANCHOR_MIN_s=T_ANCHOR_MIN,
    cambios_criticos=["version de la lista de revocacion", "conjunto de testigos", "evidencia de equivocacion registrada", "ancla de confianza (CA)"],
    ventana_residual=dict(cambio_no_critico="hasta 24 h o 63 escrituras, lo que ocurra antes", cambio_critico="0 s; hasta 600 s si hubo otra ancla en los 10 min anteriores",
    maximo_anclas_por_dia=86400 // T_ANCHOR_MIN)), pruebas=[])
a = Anchor(); [a.write(1000 + i) for i in range(63)]
T(G, "GA-01", "Umbral de cambios", "63 escrituras no criticas", "ninguno", "anclas: 0", "anclas: %d" % a.count)
a.write(2000)
T(G, "GA-02", "Umbral de cambios", "llega la escritura 64", "ninguno", "anclas: 1", "anclas: %d" % a.count)
a = Anchor(); a.write(5000, critical=True)
T(G, "GA-03", "Cambio critico", "ultima ancla hace 5000 s", "cambia el conjunto de testigos", "anclas: 1", "anclas: %d" % a.count)
a = Anchor(); [a.write(1000 + 36 * i, critical=True) for i in range(100)]; a.tick(1000 + 3600 + 600)
T(G, "GA-04", "Desgaste forzado", "un atacante provoca 100 cambios criticos en 1 h", "inundacion", "anclas: 7", "anclas: %d" % a.count,
  dem="El limite de 10 min acota el desgaste; a cambio, un cambio critico puede quedar hasta 600 s sin anclar.")
a = Anchor(); a.write(100); a.tick(86399); c1 = a.count; a.tick(86400)
T(G, "GA-05", "Ancla periodica", "1 cambio no critico", "pasan 24 h", "antes de 24 h: 0; a las 24 h: 1", "antes de 24 h: %d; a las 24 h: %d" % (c1, a.count))
a = Anchor(); a.tick(10 * 86400)
T(G, "GA-06", "Sin cambios no hay escrituras", "10 dias sin cambios de estado", "ninguno", "anclas: 0", "anclas: %d" % a.count)

# =====================================================================================================
# GB. Testigos con recibo firmado
# =====================================================================================================
G = "GB_testigos"
DEM[G] = "La logica de referencia emite, verifica o rechaza el recibo asi, con firmas Ed25519 reales y verificacion estricta."
NODEM[G] = "Un recibo prueba que la clave del testigo firmo la aceptacion; NO prueba que el dato siga en su flash. La flash es un diccionario en memoria."
WN, WF = 4, 1
WQ = math.ceil((WN + WF + 1) / 2)
def wset_hash(n, f, ids): return H(pad16(b"KKUET-WSET-v1") + bytes([n, f]) + b"".join(sorted(ids)))
def ckpt(node, boot, widx, anchor, chain, wsh):
    b = pad16(b"KKUET-CKPT-v2") + node.id + struct.pack(">III", boot, widx, anchor) + chain + wsh        # 124
    return b, node.sk.sign(b)
def ck_id(body): return H(pad16(b"KKUET-CKID-v1") + body)[:16]
ST_STORED, ST_SUPERSEDED, ST_EQUIV, ST_NOTSET = 1, 2, 3, 4
def receipt(wit, body, status):
    b = pad16(b"KKUET-WRCPT-v1") + body[16:48] + wit.id + body[48:124] + ck_id(body) + bytes([status])     # 173
    return b + wit.sk.sign(b)
def rc_check(rc, body, ids):
    if len(rc) != 237 or rc[:16] != pad16(b"KKUET-WRCPT-v1"): return "recibo invalido: formato"
    wid = rc[48:80]
    if wid not in ids: return "recibo invalido: firmante fuera del conjunto"
    if not strict_ok(r3.KEYS[wid], rc[:173], rc[173:]): return "recibo invalido: firma"
    if rc[16:48] != body[16:48] or rc[80:156] != body[48:124] or rc[156:172] != ck_id(body): return "recibo invalido: no corresponde a este checkpoint"
    if rc[172] != ST_STORED: return "recibo no positivo (estado %d)" % rc[172]
    return "recibo valido de " + NAMES[wid]
class Wit:
    def __init__(s, node, mode="honesto"): s.node = node; s.mode = mode; s.flash = {}; s.evid = []; s.up = True
    def accept(s, body, sig, n, f, ids):
        if not s.up or s.mode == "mudo": return None
        sid = body[16:48]
        if len(body) != 124 or not strict_ok(r3.KEYS.get(sid, b"\x00" * 32), body, sig): return None
        if body[92:124] != wset_hash(n, f, ids) or s.node.id not in ids: return receipt(s.node, body, ST_NOTSET)
        cur = s.flash.get(sid)
        if cur:
            if body[48:56] < cur["body"][48:56]: return receipt(s.node, cur["body"], ST_SUPERSEDED)
            if body[48:56] == cur["body"][48:56] and body != cur["body"]:
                s.evid.append((cur["body"], cur["sig"], body, sig)); return receipt(s.node, cur["body"], ST_EQUIV)
            if body == cur["body"]: return receipt(s.node, body, ST_STORED)
        if s.mode != "firma_y_descarta": s.flash[sid] = dict(body=body, sig=sig, commit=[])       # escritura duradera ANTES de firmar
        return receipt(s.node, body, ST_STORED)
    def commit(s, sid, cid, rcs):
        cur = s.flash.get(sid)
        if s.up and cur and ck_id(cur["body"]) == cid: cur["commit"] = list(rcs)
    def query(s, sid, nonce):
        if not s.up or s.mode == "mudo": return None
        cur = s.flash.get(sid); has = 1 if cur else 0
        b = pad16(b"KKUET-WRSP-v1") + sid + s.node.id + nonce + bytes([has]) + (ck_id(cur["body"]) + cur["body"][48:56] if cur else b"\x00" * 24)
        return dict(resp=b + s.node.sk.sign(b), body=cur["body"] if cur else None, sig=cur["sig"] if cur else None, commit=cur["commit"] if cur else [])
class Sw5:
    def __init__(s, node, wits, n=WN, f=WF):
        s.node, s.wits, s.n, s.f = node, wits, n, f; s.ids = [w.node.id for w in wits]; s.wsh = wset_hash(n, f, s.ids)
        s.q = math.ceil((n + f + 1) / 2); s.widx = 0; s.chain = b"\x00" * 32; s.hist = []; s.log = []
    def write(s, tag):
        s.widx += 1; s.chain = H(pad16(b"KKUET-STCH-v1") + s.chain + H(tag)); body, sig = ckpt(s.node, 41, s.widx, 0, s.chain, s.wsh)
        rcs = [r for r in (w.accept(body, sig, s.n, s.f, s.ids) for w in s.wits) if r]
        good = [r for r in rcs if rc_check(r, body, s.ids).startswith("recibo valido")]
        ok = len({r[48:80] for r in good}) >= s.q
        if ok: [w.commit(s.node.id, ck_id(body), good) for w in s.wits]
        s.hist.append((body, sig)); s.log.append((len(good), ok)); return body, sig, rcs
def load5(node, local, wits, ids, q, nonce=b"\x11" * 16):
    """local = (boot, widx) del fichero cargado (las comprobaciones de HMAC y ancla son las de la ronda 4)."""
    seen = {}; held = []
    for w in wits:
        r = w.query(node.id, nonce)
        if not r or len(r["resp"]) != 185 or not strict_ok(w.node.pk, r["resp"][:121], r["resp"][121:]) or r["resp"][80:96] != nonce: continue
        if r["resp"][96] == 0: seen[w.node.id] = (0, 0); continue
        if not strict_ok(node.pk, r["body"], r["sig"]) or ck_id(r["body"]) != r["resp"][97:113]: continue
        seen[w.node.id] = struct.unpack(">II", r["body"][48:56])
        for rc in r["commit"]:
            if rc_check(rc, r["body"], ids).startswith("recibo valido"): held.append((rc[48:80], seen[w.node.id]))
    liars = sorted({NAMES[wid] for wid, key in held if wid in seen and seen[wid] < key})
    best = max(seen.values()) if seen else (0, 0)
    if best > local: v = "ROLLBACK DETECTADO: un testigo guarda la escritura %d" % best[1]
    elif len(seen) >= q: v = "CONFIRMADO"
    else: v = "PROVISIONAL: %d de %d respuestas" % (len(seen), q)
    return v + ("; TESTIGO INCONSISTENTE: " + ",".join(liars) if liars else "")
def envw(modes=("honesto",) * 4, writes=3):
    wits = [Wit(n, m) for n, m in zip((NB, NC, ND, NE), modes)]; sw = Sw5(NA, wits); out = [sw.write(b"estado %d" % i) for i in range(1, writes + 1)]
    return sw, wits, out
sw, wits, out = envw(); body3, sig3, rcs3 = out[2]
RES[G] = dict(modelo_de_fallos=dict(n=WN, f=WF, quorum=WQ, bizantinos_max=WF, resto="fallo por caida con recuperacion y almacenamiento persistente",
    condicion_de_seguridad="2q - n >= f + 1  (aqui 6 - 4 = 2)", condicion_de_disponibilidad="al menos q testigos alcanzables y honestos (aqui 3 de 4)"),
    vector=dict(witness_set_hash=hx(sw.wsh), checkpoint=hx(body3), firma_checkpoint=hx(sig3), checkpoint_id=hx(ck_id(body3)), recibo_de_B=hx(rcs3[0]),
    len_checkpoint=len(body3), len_recibo=len(rcs3[0])), pruebas=[])
T(G, "GB-01", "Recibos de un checkpoint", "4 testigos honestos", "escritura 3", "4 recibos validos; confirmado: True", "%d recibos validos; confirmado: %s" % sw.log[2])
ow = r4.Witness(NB); tp = r4.Tpm(); b1 = r4.st_pack(tp, 41, 1, 0, b"\x00" * 32, r4.T1); b2 = r4.st_pack(tp, 41, 2, 0, r4.st_chain(b1), r4.T2)
c2_, c1_ = r4.ck_body(NA.id, b2), r4.ck_body(NA.id, b1); ow.accept(c2_, NA.sk.sign(c2_)); rold = ow.accept(c1_, NA.sk.sign(c1_))
T(G, "GB-02", "Reproducir el defecto de la ronda 4", "testigo de la ronda 4 con la escritura 2 guardada", "se le envia la escritura 1", "ack sin almacenar: True",
  "ack sin almacenar: %s" % (rold == "ack" and ow.flash[NA.id][0] == c2_), dem="DEFECTO CONFIRMADO en el codigo de la ronda 4: ACK positivo de un checkpoint que no se guardo.")
r_old = wits[0].accept(*out[0][:2], WN, WF, sw.ids)
T(G, "GB-03", "Checkpoint antiguo", "testigo con la escritura 3", "se le envia la escritura 1", "recibo invalido: no corresponde a este checkpoint|estado 2 referido a la escritura 3: True",
  rc_check(r_old, out[0][0], sw.ids) + "|estado 2 referido a la escritura 3: %s" % (r_old[172] == ST_SUPERSEDED and r_old[156:172] == ck_id(body3)))
T(G, "GB-04", "Recibo de otro checkpoint", "recibo valido de la escritura 2", "se presenta como recibo de la escritura 3", "recibo invalido: no corresponde a este checkpoint", rc_check(out[1][2][0], body3, sw.ids))
fake = receipt(NM, body3, ST_STORED)
T(G, "GB-05", "Recibo de quien no es testigo", "M no esta en el conjunto", "M firma un recibo", "recibo invalido: firmante fuera del conjunto", rc_check(fake, body3, sw.ids))
forg = rcs3[0][:173] + NA.sk.sign(rcs3[0][:173])
T(G, "GB-06", "El switch se fabrica un recibo", "recibo de B", "el switch observado sustituye la firma por la suya", "recibo invalido: firma", rc_check(forg, body3, sw.ids))
bodyx, sigx = ckpt(NA, 41, 4, 0, sw.chain, wset_hash(WN, WF, [NB.id, NC.id, ND.id, NM.id]))
rx_ = wits[3].accept(bodyx, sigx, WN, WF, [NB.id, NC.id, ND.id, NM.id])
T(G, "GB-07", "Conjunto de testigos distinto", "E recibe un checkpoint cuyo conjunto declarado no le incluye", "checkpoint con otro Witness_Set_Hash", "recibo no positivo (estado 4)", rc_check(rx_, bodyx, sw.ids))
bodye, sige = ckpt(NA, 41, 3, 0, H(b"otro estado"), sw.wsh); re_ = wits[0].accept(bodye, sige, WN, WF, sw.ids)
T(G, "GB-08", "Equivocacion del switch", "testigo con la escritura 3", "otro contenido con el mismo Write_Index", "estado 3; evidencia guardada: 1", "estado %d; evidencia guardada: %d" % (re_[172], len(wits[0].evid)))
s1_, w1_, _ = envw(("honesto", "honesto", "honesto", "mudo")); s2_, w2_, _ = envw(("honesto", "honesto", "mudo", "mudo"))
T(G, "GB-09", "Disponibilidad del quorum", "n=4, f=1, q=3", "un testigo mudo; dos testigos mudos", "con 1 mudo: confirmado True; con 2 mudos: confirmado False",
  "con 1 mudo: confirmado %s; con 2 mudos: confirmado %s" % (s1_.log[2][1], s2_.log[2][1]))
sw, wits, out = envw(("honesto", "firma_y_descarta", "honesto", "honesto"), writes=1); wits[1].mode = "firma_y_descarta"
wits[1].mode = "honesto"; sw.wits = wits; _ = None
sw, wits, out = envw(writes=1); wits[1].mode = "firma_y_descarta"; sw.write(b"estado 2"); sw.write(b"estado 3")
T(G, "GB-10", "Testigo que firma el recibo y no guarda", "C guardo la escritura 1; firma recibos de la 2 y la 3 sin almacenarlas", "rollback del switch a la escritura 1",
  "ROLLBACK DETECTADO: un testigo guarda la escritura 3; TESTIGO INCONSISTENTE: C", load5(NA, (41, 1), wits, sw.ids, sw.q),
  dem="Los recibos repartidos en el certificado de confirmacion dejan al testigo mentiroso contradicho por su propia firma.",
  nodem=NODEM[G] + " La contradiccion solo aparece si otro testigo honesto conserva el certificado.")
sw, wits, out = envw(); wits[0].flash.clear(); v1 = load5(NA, (41, 3), wits, sw.ids, sw.q); wits[1].flash.clear(); v2 = load5(NA, (41, 3), wits, sw.ids, sw.q)
T(G, "GB-11", "Perdida de testigos", "4 testigos con la escritura 3", "uno pierde su flash; despues otro", "CONFIRMADO; TESTIGO INCONSISTENTE: B|CONFIRMADO; TESTIGO INCONSISTENTE: B,C", v1 + "|" + v2,
  dem="Un testigo que perdio su flash queda contradicho por su propio recibo: perdida de datos y mentira son indistinguibles para el protocolo. El estado local correcto se confirma igualmente.",
  nodem="Si el estado local fuese un rollback, bastaria un testigo honesto con evidencia para detectarlo; con todos vacios no se detectaria.")
sw, wits, out = envw(); [setattr(w, "up", False) for w in wits]
T(G, "GB-12", "Particion", "ningun testigo alcanzable", "carga del estado", "PROVISIONAL: 0 de 3 respuestas", load5(NA, (41, 3), wits, sw.ids, sw.q))
sw, wits, out = envw(writes=2); wits[3].up = False; sw.write(b"estado 3"); wits[3].up = True
T(G, "GB-13", "Discrepancia benigna", "E estuvo caido durante la escritura 3 y conserva la 2", "carga del estado 3", "CONFIRMADO", load5(NA, (41, 3), wits, sw.ids, sw.q))
sw, wits, out = envw(writes=1)
for w in wits[:3]: w.mode = "firma_y_descarta"
sw.write(b"estado 2"); sw.write(b"estado 3"); wits[3].up = False
T(G, "GB-14", "Mas de f testigos maliciosos", "B, C y D firman y descartan; E honesto esta caido", "rollback a la escritura 1", "CONFIRMADO", load5(NA, (41, 1), wits, sw.ids, sw.q),
  dem="RIESGO ABIERTO: fuera del modelo (3 bizantinos con f=1) el rollback se confirma. Los recibos firmados quedan como prueba para una auditoria posterior.")
wits[3].up = True
T(G, "GB-15", "El testigo honesto vuelve", "mismo escenario; E vuelve", "nueva consulta", "ROLLBACK DETECTADO: un testigo guarda la escritura 3; TESTIGO INCONSISTENTE: B,C,D", load5(NA, (41, 1), wits, sw.ids, sw.q))

# =====================================================================================================
# GC. Entropia: credito por fuente y politica DEGRADED
# =====================================================================================================
G = "GC_entropia"
DEM[G] = "La logica de referencia aplica la politica ante fuentes simuladas con la entropia DECLARADA indicada."
NODEM[G] = "La entropia declarada es un parametro; no se ha estimado ninguna fuente real segun SP 800-90B."
CREDIT_MIN, MARGIN, MAX_READ, T_DEG = 256, 2, 4096, 3600
def read_len(h): return max(1024, math.ceil(MARGIN * CREDIT_MIN / h))
def health_h(raw, h):
    rc = 1 + math.ceil(20 / h); ac = r4.apt_cutoff(512, h); run = 1
    for i in range(1, len(raw)):
        run = run + 1 if raw[i] == raw[i - 1] else 1
        if run >= rc: return "RCT"
    for w in range(0, len(raw) - 511, 512):
        if raw[w:w + 512].count(raw[w]) >= ac: return "APT"
    return None
class Rng5:
    def __init__(s, a, ha, b, hb, now=0):
        s.src = {"A": (a, ha), "B": (b, hb)}; s.state = "FAIL"; s.reason = None; s.deadline = None
        for nm, (_, h) in s.src.items():
            if read_len(h) > MAX_READ: s.reason = "fuente %s inadmisible: entropia declarada %.3f < %.3f bits/byte" % (nm, h, MARGIN * CREDIT_MIN / MAX_READ); return
        ra, ea = s._draw("A"); rb, eb = s._draw("B")
        if ea or eb: s.reason = "instanciacion: " + (ea or eb); return
        c = s._corr(ra, rb)
        if c: s.reason = "instanciacion: " + c; return
        s.d = r4.HmacDrbg(H(ra) + H(rb), H(b"nonce" + ra + rb)[:16], pad16(b"KKUET-DRBG-v1")); s.state = "OK"
    def _draw(s, nm):
        f, h = s.src[nm]; n = read_len(h)
        try: raw = f(n)
        except Exception: return None, "fuente %s bloqueada" % nm
        if len(raw) != n: return None, "fuente %s lectura corta" % nm
        t = health_h(raw, h)
        return (None, "fuente %s fallo %s" % (nm, t)) if t else (raw, None)
    @staticmethod
    def _corr(ra, rb):
        m = min(len(ra), len(rb)); eq = sum(x == y for x, y in zip(ra[:m], rb[:m]))
        return "fuentes correlacionadas (%d de %d bytes iguales)" % (eq, m) if eq * 16 > m else None
    def reseed(s, now):
        if s.state == "FAIL": return
        ra, ea = s._draw("A"); rb, eb = s._draw("B")
        if ea and eb: s.state = "FAIL"; s.reason = "reseed: ninguna fuente"; return
        if not ea and not eb:
            c = s._corr(ra, rb)
            if c: s.state = "FAIL"; s.reason = "reseed: " + c; return
            s.d.reseed(H(ra) + H(rb)); s.state = "OK"; s.reason = None; s.deadline = None; return
        s.d.reseed(H(ra or rb))                                      # una sola fuente, dimensionada para >= 256 bits declarados por si sola
        if s.deadline is None: s.deadline = now + T_DEG
        if now >= s.deadline: s.state = "FAIL"; s.reason = "DEGRADED agotado: %d s con una sola fuente" % T_DEG; return
        s.state = "DEGRADED"; s.reason = "solo fuente %s hasta t=%d" % ("B" if ea else "A", s.deadline)
    def st(s): return s.state + ((": " + s.reason) if s.reason else "")
S, blk = r4.src_seed, r4.src_block
RES[G] = dict(parametros=dict(credito_minimo_bits=CREDIT_MIN, margen=MARGIN, lectura_maxima_bytes=MAX_READ, T_DEG_s=T_DEG,
    lectura_por_entropia_declarada={str(h): read_len(h) for h in (6, 1, 0.5, 0.125)}, cortes={str(h): dict(RCT=1 + math.ceil(20 / h), APT=r4.apt_cutoff(512, h)) for h in (6, 1)}), pruebas=[])
x = Rng5(S("a"), 6, S("b"), 6)
T(G, "GC-01", "Instanciacion", "dos fuentes, 6 bits/byte declarados cada una", "ninguno", "OK", x.st())
x.src["A"] = (blk, 6); x.reseed(100)
T(G, "GC-02", "Una fuente falla en la resiembra", "generador instanciado con ambas", "la fuente A deja de responder en t=100", "DEGRADED: solo fuente B hasta t=3700", x.st())
x.reseed(3699); s1 = x.st(); x.reseed(3700)
T(G, "GC-03", "Limite temporal de DEGRADED", "DEGRADED desde t=100", "la fuente A sigue caida", "DEGRADED: solo fuente B hasta t=3700|FAIL: DEGRADED agotado: 3600 s con una sola fuente", s1 + "|" + x.st(),
  dem="Una sola fuente no se declara suficiente de forma indefinida: es una tolerancia con plazo.")
x = Rng5(S("a"), 6, S("b"), 6); x.src["A"] = (blk, 6); x.reseed(100); x.src["A"] = (S("a2"), 6); x.reseed(200)
T(G, "GC-04", "Recuperacion", "DEGRADED", "la fuente A vuelve antes del plazo", "OK", x.st())
T(G, "GC-05", "Instanciar con una sola fuente", "arranque", "fuente A bloqueada", "FAIL: instanciacion: fuente A bloqueada", Rng5(blk, 6, S("b"), 6).st())
T(G, "GC-06", "Fuente con entropia declarada insuficiente", "fuente A declarada a 0,1 bits/byte", "ninguno", "FAIL: fuente A inadmisible: entropia declarada 0.100 < 0.125 bits/byte", Rng5(S("a"), 0.1, S("b"), 6).st())
T(G, "GC-07", "Fuentes identicas", "A y B entregan el mismo flujo", "falta total de independencia", "FAIL: instanciacion: fuentes correlacionadas (1024 de 1024 bytes iguales)", Rng5(S("a"), 6, S("a"), 6).st())
def src_xor(seed, k):
    r = random.Random(seed); return lambda n: bytes(v ^ k for v in r.randbytes(n))
T(G, "GC-08", "Fuentes dependientes no identicas", "B = A XOR 0x55", "dependencia total que no produce bytes iguales", "OK", Rng5(S("a"), 6, src_xor("a", 0x55), 6).st(),
  dem="RIESGO ABIERTO: la independencia no se puede comprobar desde las salidas; hay que justificarla por diseno del hardware.")
def src_bits(seed, bits):
    r = random.Random(seed); return lambda n: bytes(r.randrange(1 << bits) for _ in range(n))
T(G, "GC-09", "Entropia sobrestimada", "fuente A con 5 bits reales por byte, declarada a 6", "sobrestimacion moderada", "OK", Rng5(src_bits("a", 5), 6, S("b"), 6).st(),
  dem="RIESGO ABIERTO: las pruebas de salud no son una estimacion de entropia; una sobrestimacion moderada pasa.")
x = Rng5(S("a"), 1, S("b"), 6)
T(G, "GC-10", "Fuente pobre pero declarada honestamente", "fuente A declarada a 1 bit/byte", "ninguno", "OK; lectura A: 1024 bytes; credito A: 1024 bits", x.st() + "; lectura A: %d bytes; credito A: %d bits" % (read_len(1), read_len(1) * 1))
x = Rng5(S("a"), 6, S("b"), 6); x.src["A"] = (blk, 6); x.src["B"] = (blk, 6); x.reseed(50)
T(G, "GC-11", "Fallan las dos", "generador en OK", "ambas fuentes caen", "FAIL: reseed: ninguna fuente", x.st())

# =====================================================================================================
# GD. Frescura por salto con respuesta por lotes
# =====================================================================================================
G = "GD_frescura_por_salto"
DEM[G] = "La verificacion de referencia confirma o retira la ruta asi, sobre anuncios y respuestas firmados reales."
NODEM[G] = "No hay red, colas ni temporizadores reales; 'sin respuesta' es un valor nulo. El coste no esta medido."
def mleaf(x): return H(b"\x00" + x)
def mnode(a, b): return H(b"\x01" + a + b)
def mtree(leaves):
    lv = [list(leaves)]
    while len(lv[-1]) > 1:
        c = lv[-1]; lv.append([mnode(c[i], c[i + 1]) if i + 1 < len(c) else c[i] for i in range(0, len(c), 2)])
    return lv
def mproof(lv, i):
    p = []
    for c in lv[:-1]:
        j = i ^ 1
        if j < len(c): p.append((i & 1, c[j]))
        i >>= 1
    return p
def mverify(leaf, proof, root):
    h = leaf
    for right, sib in proof: h = mnode(sib, h) if right else mnode(h, sib)
    return h == root
def chal2(t, e, q, signer, nxt, who, nonce): return pad16(b"KKUET-REVCHAL-v2") + t + struct.pack(">QH", e, q) + signer + nxt + who + nonce     # 170
def batch(node, cur, chals):
    c0 = chals[0]; key = (c0[58:90], c0[90:122]); rev, dg = cur.get(key, (0, b"\x00" * 32)); lv = mtree([mleaf(c) for c in chals])
    b = pad16(b"KKUET-REVBAT-v1") + c0[16:122] + bytes([0 if key in cur else 1]) + struct.pack(">H", rev) + dg + lv[-1][0] + struct.pack(">H", len(chals))  # 191
    st = b + node.sk.sign(b); return [(st, mproof(lv, i)) for i in range(len(chals))]
def check(ch, ans, want_digest):
    if ans is None: return "R20"
    st, proof = ans
    if len(st) != 255 or st[:16] != pad16(b"KKUET-REVBAT-v1") or not r3.ed_ok(r3.KEYS.get(st[58:90], b"\x00" * 32), st[:191], st[191:]): return "R21"
    if st[16:122] != ch[16:122] or len(proof) > 16 or not mverify(mleaf(ch), proof, st[157:189]): return "R21"
    return "ok" if (st[122] == 0 and st[125:157] == want_digest) else "R19"
def confirm_path(me, upd, transport, rng):
    t, e, q, bl = upd; dg = r4.digests(upd)
    for i in range(len(bl) - 1):
        ch = chal2(t, e, q, bl[i][0][:32], bl[i][0][32:64], me, rng.randbytes(16)); r = check(ch, transport(i, ch), dg[i])
        if r != "ok": return "%s en el bloque %d (%s): ruta retirada" % (r, i, NAMES[bl[i][0][:32]])
    return "confirmada (%d desafios)" % (len(bl) - 1)
Lab, Lbc, Lcm, Lmd = r3.S1["LSID"], r3.quick_lsid(NB, NC, "BC"), r3.quick_lsid(NC, NM, "CM"), r3.quick_lsid(NM, ND, "MD")
org = (NA.id, r3.E0, r3.Q0, [])
a_b0 = r3.append(NA, org, NB.id, Lab, 0, 0, 200)
b_c0 = r3.append(NB, a_b0, NC.id, Lbc, 0, 200, 300); b_c1 = r3.append(NB, a_b0, NC.id, Lbc, 1, 200, 900)
c_m0 = r3.append(NC, b_c0, NM.id, Lcm, 0, 300, 100); c_m1 = r3.append(NC, b_c1, NM.id, Lcm, 1, 900, 100)
m_old = r3.append(NM, c_m0, ND.id, Lmd, 0, 100, 100); m_new = r3.append(NM, c_m1, ND.id, Lmd, 1, 100, 100)
CUR = {NA.id: {(NA.id, NB.id): (0, r4.digests(a_b0)[0])}, NB.id: {(NB.id, NC.id): (1, r4.digests(b_c1)[1])}, NC.id: {(NC.id, NM.id): (1, r4.digests(c_m1)[2])}}
LIE_C = {(NC.id, NM.id): (0, r4.digests(c_m0)[2])}; LIE_B = {(NB.id, NC.id): (0, r4.digests(b_c0)[1])}
NODE = {n.id: n for n in (NA, NB, NC, NM, ND)}
def tr(lies=None, drop=()):
    lies = lies or {}
    return lambda i, ch: None if i in drop else batch(NODE[ch[58:90]], lies.get(ch[58:90], CUR[ch[58:90]]), [ch])[0]
def mkD():
    r = r3.Receiver(ND.id); r.links = {NM.id: (Lmd, 100)}; return r
rr = random.Random(55)
ex = batch(NB, CUR[NB.id], [chal2(NA.id, r3.E0, r3.Q0, NB.id, NC.id, ND.id, bytes(range(16)))])[0]
RES[G] = dict(parametros=dict(T_RECHECK_s=30, T_CHAL_s=5, T_BATCH_s=1, obsolescencia_maxima_s=36, len_desafio=170, len_declaracion=255),
    vector=dict(desafio=hx(chal2(NA.id, r3.E0, r3.Q0, NB.id, NC.id, ND.id, bytes(range(16)))), declaracion_de_B=hx(ex[0]), prueba_merkle_vacia_con_lote_de_1=len(ex[1]) == 0), pruebas=[])
R = mkD(); a = R.rx(r3.encode(m_new), NM.id, 0)
T(G, "GD-01", "Ruta de 4 saltos vigente", "A-B-C-M-D; B en revision 1", "ninguno", "aceptado, metrica=1300|confirmada (3 desafios)", a + "|" + confirm_path(ND.id, m_new, tr(), rr))
R = mkD(); a = R.rx(r3.encode(m_old), NM.id, 0)
c4 = r4.confirm(R, m_old, lambda ch: r4.resp(NC, ch, LIE_C), bytes(16))
T(G, "GD-02", "Limite de la regla de la ronda 4", "B cambio a revision 1; C y M coludidos presentan la cadena antigua", "D aplica la regla de la ronda 4 (solo el penultimo bloque)", "confirmada", c4,
  dem="DEFECTO de alcance de la ronda 4: con el penultimo firmante coludido, un bloque obsoleto mas arriba no se detecta.")
T(G, "GD-03", "Mismo ataque con desafio por salto", "igual que GD-02", "D desafia a A, B y C", "R19 en el bloque 1 (B): ruta retirada", confirm_path(ND.id, m_old, tr({NC.id: LIE_C}), rr))
T(G, "GD-04", "Desafio descartado en un salto", "ruta vigente", "M no reenvia el desafio dirigido a B", "R20 en el bloque 1 (B): ruta retirada", confirm_path(ND.id, m_new, tr(drop=(1,)), rr))
chs = [chal2(NA.id, r3.E0, r3.Q0, NB.id, NC.id, n.id, rr.randbytes(16)) for n in (ND, NE, NM, NA, NC, ND, NE, NM)]
ans = batch(NB, CUR[NB.id], chs)
T(G, "GD-05", "Respuesta por lotes", "8 desafios al mismo firmante en el mismo segundo", "una sola firma con raiz de Merkle", "firmas: 1; respuestas validas: 8; longitud de prueba: 3 hashes",
  "firmas: %d; respuestas validas: %d; longitud de prueba: %d hashes" % (len({a_[0] for a_ in ans}), sum(check(c, a_, CUR[NB.id][(NB.id, NC.id)][1]) == "ok" for c, a_ in zip(chs, ans)), len(ans[0][1])))
outsider = chal2(NA.id, r3.E0, r3.Q0, NB.id, NC.id, ND.id, b"\xee" * 16)
T(G, "GD-06", "Nonce que no esta en el lote", "declaracion valida para otros 8 nonces", "se presenta para un noveno", "R21", check(outsider, ans[0], CUR[NB.id][(NB.id, NC.id)][1]))
other = chal2(NA.id, r3.E0, r3.Q0, NA.id, NB.id, ND.id, chs[0][154:170])
T(G, "GD-07", "Declaracion de otra arista", "declaracion de B sobre B-C", "se presenta como respuesta sobre A-B", "R21", check(other, ans[0], CUR[NA.id][(NA.id, NB.id)][1]))
T(G, "GD-08", "Todos los intermedios coludidos", "B, C y M mienten; A no ha cambiado", "cadena antigua", "confirmada (3 desafios)", confirm_path(ND.id, m_old, tr({NB.id: LIE_B, NC.id: LIE_C}), rr),
  dem="RIESGO ABIERTO: si el propio firmante del bloque obsoleto miente, ningun desafio lo descubre.")
CUR_T0 = {NB.id: LIE_B, NC.id: LIE_C}; c0_ = confirm_path(ND.id, m_old, tr(CUR_T0), rr); c30 = confirm_path(ND.id, m_old, tr(), rr)
T(G, "GD-09", "Cambio entre dos comprobaciones", "confirmada en t=0 con revision 0 vigente; B cambia en t=5", "M sigue con la cadena antigua; nuevo desafio en t=30",
  "confirmada (3 desafios)|R19 en el bloque 1 (B): ruta retirada", c0_ + "|" + c30, dem="VENTANA DECLARADA: entre t=5 y t=30 el trafico sigue un coste obsoleto. No es frescura instantanea.")

# =====================================================================================================
# GE. Compromiso y revelacion de la semilla de muestreo
# =====================================================================================================
G = "GE_semilla"
DEM[G] = "La maquina de estados de referencia da ese veredicto; perdidas simuladas e independientes."
NODEM[G] = "No hay enlace real. Un receptor malicioso que reciba la semilla antes de tiempo y calle no se detecta."
WIN, RATE = 1024, 16
k_tok, k_ack = r4.k_tok, r4.k_ack
def commit_(lsid, w, seed): return H(pad16(b"KKUET-SMPC-v1") + lsid + struct.pack(">I", w) + seed)
def is_s(seed, c): return HM(seed, struct.pack(">Q", c))[0] < 256 // RATE
def tok(c, f): return HM(k_tok, struct.pack(">Q", c) + f)[:16]
def bm(flags): return bytes(sum((1 << b) for b in range(8) if flags[8 * j + b]) for j in range(len(flags) // 8))
def tag_(lsid, w, seed, bitmap, toks): return HM(k_ack, pad16(b"KKUET-SACK-v2") + lsid + struct.pack(">I", w) + seed + bitmap + b"".join(toks))[:16]
LS = r4.LSID2
def run(seed_rng, loss=0.0, w=9, commit_lost=False, wrong_seed=False, early=False, rx="honesto", overclaim=0, closed_lost=False, ack_lost=False, cut=None, swap_after=False):
    r = random.Random(seed_rng); first = w * WIN; n = cut or WIN
    frames = {c: r.randbytes(48) for c in range(first, first + n)}; seed = r.randbytes(32); C = commit_(LS, w, seed)
    rx_commit = None if commit_lost else C
    got = {c for c in frames if r.random() >= loss}; real = 1 - len(got) / n
    if cut: return dict(v="VOID: ventana incompleta", real=real)
    if early and rx == "honesto": return dict(v="VOID: el receptor denuncia revelacion anticipada", real=real)
    if early and rx == "aprovecha":
        got = {c for c in frames if c in got or is_s(seed, c)}                       # protege las muestreadas que conoce de antemano
    if rx_commit is None: return dict(v="VOID: sin compromiso", real=real)
    claim = [c in got for c in range(first, first + WIN)]
    lost = [i for i, f in enumerate(claim) if not f]; r.shuffle(lost)
    for i in lost[:overclaim]: claim[i] = True                                       # declara recibidas tramas que perdio
    if closed_lost: return dict(v="ventana contada como perdida: sin cierre del receptor", real=real)
    closed = bm(claim)
    rev = r.randbytes(32) if wrong_seed else seed
    if commit_(LS, w, rev) != rx_commit: return dict(v="el receptor rechaza la revelacion: no coincide con el compromiso", real=real)
    if swap_after: claim = [True] * WIN
    toks = [tok(c, frames[c]) if c in got else b"\x00" * 16 for i, c in enumerate(range(first, first + WIN)) if claim[i] and is_s(seed, c)]
    t_ = tag_(LS, w, seed, bm(claim), toks)
    if ack_lost: return dict(v="ventana contada como perdida: sin acuse", real=real)
    cl = [(closed[i // 8] >> (i % 8)) & 1 for i in range(WIN)]
    exp = tag_(LS, w, seed, closed, [tok(c, frames[c]) for i, c in enumerate(range(first, first + WIN)) if cl[i] and is_s(seed, c)])
    if not hmac.compare_digest(exp, t_): return dict(v="acuse invalido: ventana contada como perdida", real=real)
    return dict(v="verificado", declared=1 - sum(cl) / WIN, real=real)
x0 = run(1, 0.02)
RES[G] = dict(parametros=dict(ventana=WIN, muestreo="1/16", copias_de_cada_mensaje=3, max_void_por_64_ventanas=2, bytes_por_ventana=dict(COMMIT=4 + 32, CLOSED=4 + 128, REVEAL=4 + 32, ACK=4 + 16)),
    prob_no_detectar_m_tramas_declaradas_de_mas={str(m): (15 / 16) ** m for m in (1, 10, 50, 100, 200)}, pruebas=[])
T(G, "GE-01", "Ventana honesta", "2 % de perdidas", "ninguno", "verificado; declarada = real: True", "%s; declarada = real: %s" % (x0["v"], abs(x0["declared"] - x0["real"]) < 1e-9))
T(G, "GE-02", "Semilla revelada distinta de la comprometida", "compromiso recibido", "el emisor revela otra semilla", "el receptor rechaza la revelacion: no coincide con el compromiso", run(2, wrong_seed=True)["v"],
  dem="El emisor no puede elegir la muestra despues de ver que tramas se perdieron.")
T(G, "GE-03", "Revelacion anticipada, receptor honesto", "ventana en curso", "llega REVEAL antes de que el receptor envie CLOSED", "VOID: el receptor denuncia revelacion anticipada", run(3, early=True)["v"])
est = [run(100 + i, 0.10, early=True, rx="aprovecha") for i in range(20)]
def sloss(x): return 0
ok_all = all(e["v"] == "verificado" for e in est); realm = sum(e["real"] for e in est) / 20
T(G, "GE-04", "Revelacion anticipada, receptor que la aprovecha", "10 % de perdidas; el receptor conoce la semilla durante la ventana", "recupera o protege solo las muestreadas y calla",
  "todas verificadas: True", "todas verificadas: %s" % ok_all, dem="RIESGO ABIERTO: una fuga de la semilla ante un receptor malicioso no deja rastro. La perdida real media fue %.3f." % realm)
def und(m, trials=1500):
    return sum(run(5000 + m * 10000 + i, 0.25, overclaim=m)["v"] == "verificado" for i in range(trials)) / trials
u = {m: und(m) for m in (1, 10, 50)}
T(G, "GE-05", "Receptor que declara de mas en el cierre", "25 % de perdidas; 1500 ventanas por caso", "marca como recibidas m tramas perdidas, sin conocer la muestra",
  "tasa de no deteccion dentro de +-0,04 de (15/16)^m para m=1,10,50: True", "tasa de no deteccion dentro de +-0,04 de (15/16)^m para m=1,10,50: %s" % all(abs(u[m] - (15 / 16) ** m) < 0.04 for m in u),
  dem="La probabilidad de colar m tramas falsas es (15/16)^m: medido %s." % {m: round(v, 3) for m, v in u.items()}, nodem=NODEM[G] + " Declarar de mas unas pocas tramas pasa casi siempre: la garantia es estadistica.")
T(G, "GE-06", "Compromiso perdido", "las tres copias de COMMIT se pierden", "ninguno", "VOID: sin compromiso", run(6, commit_lost=True)["v"])
T(G, "GE-07", "Cierre perdido", "las tres copias de CLOSED se pierden", "ninguno", "ventana contada como perdida: sin cierre del receptor", run(7, closed_lost=True)["v"])
T(G, "GE-08", "Acuse perdido", "las tres copias de ACK se pierden", "ninguno", "ventana contada como perdida: sin acuse", run(8, ack_lost=True)["v"])
T(G, "GE-09", "Ventana incompleta", "el enlace se reinicia en la trama 500", "ninguno", "VOID: ventana incompleta", run(9, cut=500)["v"])
T(G, "GE-10", "Receptor que cambia su declaracion tras la revelacion", "CLOSED enviado con las perdidas reales", "el ACK se calcula como si lo hubiera recibido todo", "acuse invalido: ventana contada como perdida", run(10, 0.05, swap_after=True)["v"],
  dem="El emisor verifica contra el bitmap de CLOSED, fijado antes de conocer la semilla.")
voids = 10; counted = max(0, voids - 2)
T(G, "GE-11", "Abuso de VOID", "64 ventanas", "el receptor denuncia revelacion anticipada en 10", "ventanas contadas como perdidas: 8", "ventanas contadas como perdidas: %d" % counted, nodem="Es aritmetica de la regla, no una ejecucion.")
def classify(tx, rx_ok, rx_fec, fwd, local, d_cong, d_int):
    out = []
    if tx - rx_ok - rx_fec: out.append("descuadre de contabilidad en el enlace: %d" % (tx - rx_ok - rx_fec))
    if rx_fec: out.append("perdida fisica declarada por el receptor: %d" % rx_fec)
    if d_cong: out.append("descarte por congestion declarado: %d" % d_cong)
    if d_int: out.append("descarte interno declarado: %d" % d_int)
    if rx_ok - fwd - local - d_cong - d_int: out.append("descuadre interno del nodo: %d" % (rx_ok - fwd - local - d_cong - d_int))
    return "; ".join(out) or "coherente"
T(G, "GE-12", "Categorias de perdida", "A envia 100000; B declara 99000 integras, 800 incorregibles, reenvia 97000, 500 por congestion, 300 internas", "libros firmados de A y B",
  "descuadre de contabilidad en el enlace: 200; perdida fisica declarada por el receptor: 800; descarte por congestion declarado: 500; descarte interno declarado: 300; descuadre interno del nodo: 1200",
  classify(100000, 99000, 800, 97000, 0, 500, 300), dem="Las cuatro categorias se separan; solo los dos descuadres son hechos comprobables, el resto son declaraciones.")

# =====================================================================================================
# GF. KKUET_CERT
# =====================================================================================================
G = "GF_cert"
DEM[G] = "El analizador y validador de referencia acepta o rechaza ese certificado, con verificacion estricta de Ed25519."
NODEM[G] = "No hay segunda implementacion. La comprobacion de fechas usa una hora que se pasa como parametro: el problema del reloj sigue abierto."
class CA:
    def __init__(s, v): s.sk = Ed25519PrivateKey.from_private_bytes(bytes([v]) * 32); s.pk = s.sk.public_key().public_bytes(**r3.RAW); s.kid = hashlib.sha3_256(s.pk).digest()
ROOT, INTER, ROGUE = CA(0xCA), CA(0xCB), CA(0xCC)
def tlv(t, crit, val): return bytes([t, 1 if crit else 0]) + struct.pack(">H", len(val)) + val
def cert(issuer, ctype, serial, pk_id, pk_dh, nb, na, exts=b"", subject=None, flags=0, version=1, sign_bytes=None):
    tbs = b"KKC1" + bytes([version, ctype]) + struct.pack(">HQ", flags, serial) + issuer.kid + (subject or hashlib.sha3_256(pk_id).digest()) + pk_id + pk_dh + struct.pack(">QQH", nb, na, len(exts)) + exts
    return tbs + issuer.sk.sign(pad16(b"KKUET-CERT-v1") + (sign_bytes or tbs))
def cert_hash(c): return H(pad16(b"KKUET-CERTH-v1") + c)
KNOWN_EXT = {1, 2, 4}
def parse(c):
    if len(c) < 226: return "C01 longitud"
    if c[:4] != b"KKC1": return "C02 magia"
    if c[4] != 1: return "C03 version"
    if c[5] not in (1, 2, 3): return "C04 tipo"
    if c[6:8] != b"\x00\x00": return "C05 flags reservados"
    el = struct.unpack(">H", c[160:162])[0]
    if el > 1024 or len(c) != 226 + el: return "C01 longitud"
    d = dict(type=c[5], serial=struct.unpack(">Q", c[8:16])[0], issuer=c[16:48], subject=c[48:80], pk=c[80:112], dh=c[112:144],
             nb=struct.unpack(">Q", c[144:152])[0], na=struct.unpack(">Q", c[152:160])[0], tbs=c[:162 + el], sig=c[162 + el:], ext={})
    p = 162; last = 0
    while p < 162 + el:
        if p + 4 > 162 + el: return "C06 extension truncada"
        t, fl, ln = c[p], c[p + 1], struct.unpack(">H", c[p + 2:p + 4])[0]
        if p + 4 + ln > 162 + el: return "C06 extension truncada"
        if t <= last: return "C07 extensiones no ordenadas o repetidas"
        if fl > 1: return "C08 flags de extension"
        if t not in KNOWN_EXT and fl == 1: return "C09 extension critica desconocida"
        d["ext"][t] = c[p + 4:p + 4 + ln]; last = t; p += 4 + ln
    if d["subject"] != hashlib.sha3_256(d["pk"]).digest(): return "C10 Subject_ID no es SHA3-256(PK_ID)"
    A = r2.dec_strict(d["pk"])
    if A is None or r2.peq(r2.pmul(8, A), r2.IDENT) or not r2.peq(r2.pmul(r2.L, A), r2.IDENT): return "C11 PK_ID no valida"
    if d["type"] == 3 and d["dh"] == b"\x00" * 32: return "C12 PK_DH ausente"
    if d["type"] != 3 and d["dh"] != b"\x00" * 32: return "C12 PK_DH en un certificado de CA"
    if d["nb"] > d["na"]: return "C13 fechas invertidas"
    if 1 in d["ext"] and (len(d["ext"][1]) % 32 or d["type"] != 3): return "C14 Allowed_Neighbors mal formada"
    if 2 in d["ext"] and (len(d["ext"][2]) != 1 or d["type"] == 3): return "C14 Max_Path_Len mal formada"
    return d
def validate(leaf, chain, roots, now, want_type=3):
    d = parse(leaf)
    if isinstance(d, str): return d
    if d["type"] != want_type: return "C15 tipo inesperado"
    depth = 0
    while True:
        if now < d["nb"]: return "C16 aun no valido"
        if now > d["na"]: return "C17 caducado"
        if d["type"] == 1:
            if d["issuer"] != d["subject"] or d["subject"] not in roots: return "C18 raiz no confiable"
            return "OK" if strict_ok(d["pk"], pad16(b"KKUET-CERT-v1") + d["tbs"], d["sig"]) else "C19 firma"
        iss = next((c for c in chain if not isinstance(parse(c), str) and parse(c)["subject"] == d["issuer"]), None)
        if iss is None: return "C20 emisor no encontrado"
        pi = parse(iss)
        if pi["type"] == 3: return "C21 el emisor no es una CA"
        if not strict_ok(pi["pk"], pad16(b"KKUET-CERT-v1") + d["tbs"], d["sig"]): return "C19 firma"
        depth += 1
        if depth > 2: return "C22 cadena demasiado larga"
        d = pi
NB_, NA_ = 1798761600, 1830297600                                                    # 2027-01-01 y 2028-01-01 UTC
NOW = 1800000000
dhA = X25519PrivateKey.from_private_bytes(H(b"dh estatica de A")).public_key().public_bytes(**r3.RAW)
dhB = X25519PrivateKey.from_private_bytes(H(b"dh estatica de B")).public_key().public_bytes(**r3.RAW)
c_root = cert(ROOT, 1, 1, ROOT.pk, bytes(32), NB_, NA_ + 10 * 31536000, tlv(2, True, b"\x01"))
c_int = cert(ROOT, 2, 2, INTER.pk, bytes(32), NB_, NA_, tlv(2, True, b"\x00"))
c_A = cert(INTER, 3, 1001, NA.pk, dhA, NB_, NA_, tlv(1, False, NB.id + NC.id) + tlv(4, False, b"switch A, banco de pruebas"))
c_B = cert(INTER, 3, 1002, NB.pk, dhB, NB_, NA_)
ROOTS = {ROOT.kid}; CH = [c_int, c_root]
RES[G] = dict(vector=dict(raiz_seed="ca" * 32, intermedia_seed="cb" * 32, cert_raiz=hx(c_root), cert_intermedia=hx(c_int), cert_A=hx(c_A), cert_B=hx(c_B),
    cert_hash_A=hx(cert_hash(c_A)), cert_hash_B=hx(cert_hash(c_B)), len_cert_A=len(c_A), len_cert_B=len(c_B), ahora=NOW, not_before=NB_, not_after=NA_), pruebas=[])
T(G, "GF-01", "Cadena valida", "raiz en el almacen de confianza; intermedia; switch A", "ninguno", "OK|OK", validate(c_A, CH, ROOTS, NOW) + "|" + validate(c_B, CH, ROOTS, NOW))
bad = bytearray(c_A); bad[150] ^= 1
T(G, "GF-02", "Campo alterado", "certificado de A", "un bit de Not_Before cambiado", "C19 firma", validate(bytes(bad), CH, ROOTS, NOW))
T(G, "GF-03", "Emisor no confiable", "CA ajena", "certificado de A firmado por una CA que no esta en la cadena", "C20 emisor no encontrado", validate(cert(ROGUE, 3, 1, NA.pk, dhA, NB_, NA_), CH, ROOTS, NOW))
c_rr = cert(ROGUE, 1, 9, ROGUE.pk, bytes(32), NB_, NA_)
T(G, "GF-04", "Raiz autofirmada ajena", "raiz que no esta en el almacen", "cadena completa bajo otra raiz", "C18 raiz no confiable", validate(cert(ROGUE, 3, 1, NA.pk, dhA, NB_, NA_), [c_rr], ROOTS, NOW))
T(G, "GF-05", "Subject_ID que no corresponde a la clave", "CA honesta engañada o maliciosa", "Subject_ID de B con la clave de A", "C10 Subject_ID no es SHA3-256(PK_ID)", validate(cert(INTER, 3, 5, NA.pk, dhA, NB_, NA_, subject=NB.id), CH, ROOTS, NOW))
T(G, "GF-06", "Caducado y aun no valido", "certificado de A", "ahora = Not_After + 1; ahora = Not_Before - 1", "C17 caducado|C16 aun no valido", validate(c_A, CH, ROOTS, NA_ + 1) + "|" + validate(c_A, CH, ROOTS, NB_ - 1))
T(G, "GF-07", "Extension critica desconocida", "tipo 0x70 marcado como critico", "ninguno", "C09 extension critica desconocida", validate(cert(INTER, 3, 6, NA.pk, dhA, NB_, NA_, tlv(0x70, True, b"x")), CH, ROOTS, NOW))
T(G, "GF-08", "Extension no critica desconocida", "tipo 0x70 no critico", "ninguno", "OK", validate(cert(INTER, 3, 7, NA.pk, dhA, NB_, NA_, tlv(0x70, False, b"x")), CH, ROOTS, NOW))
T(G, "GF-09", "Extensiones desordenadas", "tipo 4 antes que tipo 1", "codificacion no canonica", "C07 extensiones no ordenadas o repetidas", validate(cert(INTER, 3, 8, NA.pk, dhA, NB_, NA_, tlv(4, False, b"x") + tlv(1, False, NB.id)), CH, ROOTS, NOW))
T(G, "GF-10", "Clave publica de orden pequeno", "PK_ID = punto identidad", "ninguno", "C11 PK_ID no valida", validate(cert(INTER, 3, 9, r2.ID_B, dhA, NB_, NA_), CH, ROOTS, NOW))
c_evil = cert(type("X", (), dict(sk=NA.sk, kid=NA.id))(), 3, 77, NM.pk, dhA, NB_, NA_)
T(G, "GF-11", "Un switch emite certificados", "A tiene un certificado de tipo 3", "A firma un certificado para M", "C21 el emisor no es una CA", validate(c_evil, [c_A, c_int, c_root], ROOTS, NOW))
T(G, "GF-12", "Truncado y byte sobrante", "certificado de A", "se quita el ultimo byte; se anade uno", "C01 longitud|C01 longitud", validate(c_A[:-1], CH, ROOTS, NOW) + "|" + validate(c_A + b"\x00", CH, ROOTS, NOW))
T(G, "GF-13", "Version y flags", "certificado de A", "Version = 2; Flags = 1", "C03 version|C05 flags reservados", validate(cert(INTER, 3, 1, NA.pk, dhA, NB_, NA_, version=2), CH, ROOTS, NOW) + "|" + validate(cert(INTER, 3, 1, NA.pk, dhA, NB_, NA_, flags=1), CH, ROOTS, NOW))
T(G, "GF-14", "Certificado de switch sin PK_DH", "tipo 3", "PK_DH a cero", "C12 PK_DH ausente", validate(cert(INTER, 3, 1, NA.pk, bytes(32), NB_, NA_), CH, ROOTS, NOW))
c_i2 = cert(INTER, 2, 3, ROGUE.pk, bytes(32), NB_, NA_); c_deep = cert(ROGUE, 3, 1, NA.pk, dhA, NB_, NA_)
T(G, "GF-15", "Cadena demasiado larga", "raiz, intermedia, segunda intermedia, switch", "ninguno", "C22 cadena demasiado larga", validate(c_deep, [c_i2, c_int, c_root], ROOTS, NOW),
  nodem=NODEM[G] + " La extension Max_Path_Len se analiza pero NO se aplica: el limite es el fijo de 2 emisores.")
T(G, "GF-16", "Firma sin etiqueta de dominio", "CA que firma los bytes sin la etiqueta", "ninguno", "C19 firma",
  validate((lambda t: t + INTER.sk.sign(t))(c_A[:-64]), CH, ROOTS, NOW))

# =====================================================================================================
# GG. Handshake de enlace v2 y cifrado por salto
# =====================================================================================================
G = "GG_salto"
DEM[G] = "El receptor de referencia acepta la trama o devuelve ese codigo de error."
NODEM[G] = "No hay segunda implementacion ni hardware. La ventana anti-replay es la de la ronda 2, no una version por palabras."
def hello2(mt, port, nid, boot, nonce, eph, ch): return bytes([mt, 0x04]) + struct.pack(">H", port) + nid + struct.pack(">Q", boot) + nonce + eph + ch + b"\x00\x00\x00\x00"   # 128
def ex32(prk, label): return HM(prk, label + b"\x01")
def session2(ni, nr, pi, pr, bi, br, noi, nor, ei, er, ci, cr):
    HI = hello2(1, pi, ni.id, bi, noi, r3.xpub(ei), cert_hash(ci)); HR = hello2(2, pr, nr.id, br, nor, r3.xpub(er), cert_hash(cr))
    TH = H(b"KKUET-LINK-TH-v2" + HI + HR); dh = X25519PrivateKey.from_private_bytes(ei).exchange(X25519PublicKey.from_public_bytes(r3.xpub(er)))
    prk = HM(TH, dh)
    return dict(HELLO_I=HI, HELLO_R=HR, TH=TH, AUTH_I=ni.sk.sign(pad16(b"KKUET-LINK-AU-I") + TH), AUTH_R=nr.sk.sign(pad16(b"KKUET-LINK-AU-R") + TH), dh=dh, PRK=prk,
        k_enc_i2r=ex32(prk, b"KKUET-LINK enc i2r"), k_enc_r2i=ex32(prk, b"KKUET-LINK enc r2i"), k_conf=ex32(prk, b"KKUET-LINK confirm"),
        k_tok_i2r=ex32(prk, b"KKUET-LINK tok i2r"), k_ack_i2r=ex32(prk, b"KKUET-LINK ack i2r"), LSID=H(pad16(b"KKUET-LSID-v3") + TH)[:16])
def peer_check(hello, c, chain, roots, now, auth, th, role):
    v = validate(c, chain, roots, now)
    if v != "OK": return "certificado: " + v
    if cert_hash(c) != hello[92:124]: return "L02 Cert_Hash no coincide con el certificado presentado"
    d = parse(c)
    if d["subject"] != hello[4:36]: return "L03 Switch_ID no coincide con el certificado"
    if hello[124:128] != b"\x00" * 4: return "L04 campo reservado"
    if not strict_ok(d["pk"], pad16(b"KKUET-LINK-AU-" + role) + th, auth): return "L05 firma AUTH"
    return "OK"
nA, nB, eA, eB = bytes(range(0x10, 0x20)), bytes(range(0x30, 0x40)), bytes(range(0x80, 0xA0)), bytes(range(0xA0, 0xC0))
S2 = session2(NA, NB, 1, 4, 41, 17, nA, nB, eA, eB, c_A, c_B)
def ratchet(k): return HM(k, b"KKUET-LINK rekey\x01")
F_DATA, F_CTRL, F_REKEY = 0x10, 0x11, 0x12
CTR_LIMIT, T_REKEY, T_OVERLAP, MAX_PHASE = 1 << 48, 3600, 2, 254
def seal(key, ftype, phase, ctr, pt):
    hdr = bytes([ftype, phase]) + struct.pack(">HQ", len(pt), ctr)
    return hdr + ChaCha20Poly1305(key).encrypt(b"\x00" * 4 + hdr[4:12], pt, hdr)
class HopRx:
    def __init__(s, k0): s.keys = {0: k0}; s.cur = 0; s.win = {0: r2.Window()}; s.old_until = None
    def rx(s, f, now=0):
        if len(f) < 28: return "E_LEN"
        ftype, phase, plen, ctr = f[0], f[1], struct.unpack(">H", f[2:4])[0], struct.unpack(">Q", f[4:12])[0]
        if ftype not in (F_DATA, F_CTRL, F_REKEY): return "E_TYPE"
        if plen != len(f) - 28: return "E_LEN"
        if phase == s.cur: key = s.keys[s.cur]
        elif phase == s.cur + 1 and phase <= MAX_PHASE: key = ratchet(s.keys[s.cur])
        elif phase == s.cur - 1 and s.old_until is not None and now < s.old_until and phase in s.keys: key = s.keys[phase]
        else: return "E_PHASE"
        if ctr >= CTR_LIMIT: return "E_COUNTER_LIMIT"
        w = s.win.get(phase) or r2.Window(); c = w.check(ctr)
        if c == "antiguo": return "E_REPLAY_OLD"
        if c == "duplicado": return "E_REPLAY_DUP"
        try: pt = ChaCha20Poly1305(key).decrypt(b"\x00" * 4 + f[4:12], f[12:], f[:12])
        except InvalidTag: return "E_TAG"
        w.update(ctr); s.win[phase] = w
        if phase == s.cur + 1:
            s.keys[phase] = key; s.old_until = now + T_OVERLAP; s.keys = {p: k for p, k in s.keys.items() if p >= phase - 1}; s.cur = phase
        return "OK"
K0 = S2["k_enc_i2r"]; K1 = ratchet(K0)
f0 = seal(K0, F_DATA, 0, 0, b"KKUET hop frame 0"); f1 = seal(K1, F_DATA, 1, 0, b"KKUET hop frame, phase 1")
RES[G] = dict(parametros=dict(cabecera_bytes=12, tag_bytes=16, limite_contador="2^48", T_REKEY_s=T_REKEY, T_OVERLAP_s=T_OVERLAP, fase_maxima=MAX_PHASE, ventana_anti_replay=2048,
    dias_hasta_2_48_a_148_8_Mpps=round(CTR_LIMIT / 148.8e6 / 86400, 1)),
    vector=dict(entradas=dict(A_port=1, B_port=4, A_boot=41, B_boot=17, A_nonce=hx(nA), B_nonce=hx(nB), A_eph_priv=hx(eA), B_eph_priv=hx(eB)),
    **{k: hx(v) for k, v in S2.items()}, k_enc_i2r_fase1=hx(K1), trama_fase0_ctr0=hx(f0), trama_fase1_ctr0=hx(f1)), pruebas=[])
T(G, "GG-01", "Handshake v2 completo", "certificados validos de A y B", "ninguno", "OK|OK", peer_check(S2["HELLO_R"], c_B, CH, ROOTS, NOW, S2["AUTH_R"], S2["TH"], b"R") + "|" + peer_check(S2["HELLO_I"], c_A, CH, ROOTS, NOW, S2["AUTH_I"], S2["TH"], b"I"))
c_B2 = cert(INTER, 3, 2002, NB.pk, dhB, NB_, NA_)
T(G, "GG-02", "Certificado distinto del comprometido", "HELLO_R lleva el hash del certificado 1002", "B presenta otro certificado valido suyo (serie 2002)", "L02 Cert_Hash no coincide con el certificado presentado", peer_check(S2["HELLO_R"], c_B2, CH, ROOTS, NOW, S2["AUTH_R"], S2["TH"], b"R"))
c_M = cert(INTER, 3, 3003, NM.pk, dhB, NB_, NA_); HRm = hello2(2, 4, NB.id, 17, nB, r3.xpub(eB), cert_hash(c_M))
T(G, "GG-03", "Identidad que no es la del certificado", "HELLO declara el Switch_ID de B", "se presenta el certificado de M", "L03 Switch_ID no coincide con el certificado", peer_check(HRm, c_M, CH, ROOTS, NOW, S2["AUTH_R"], S2["TH"], b"R"))
T(G, "GG-04", "AUTH con el rol cambiado", "AUTH_I valida", "se presenta como AUTH_R de A", "L05 firma AUTH", peer_check(S2["HELLO_I"], c_A, CH, ROOTS, NOW, S2["AUTH_I"], S2["TH"], b"R"))
T(G, "GG-05", "Certificado caducado en el handshake", "certificado de B", "ahora > Not_After", "certificado: C17 caducado", peer_check(S2["HELLO_R"], c_B, CH, ROOTS, NA_ + 5, S2["AUTH_R"], S2["TH"], b"R"))
rxh = HopRx(K0)
T(G, "GG-06", "Trama valida", "fase 0", "contador 0", "OK", rxh.rx(f0))
T(G, "GG-07", "Duplicado", "trama ya aceptada", "se repite", "E_REPLAY_DUP", rxh.rx(f0))
def flip(f, i, m=1): b = bytearray(f); b[i] ^= m; return bytes(b)
fx = seal(K0, F_DATA, 0, 7, b"x" * 20)
T(G, "GG-08", "Cabecera alterada campo a campo", "trama valida con contador 7", "tipo 0x10->0x11; fase 0->1; longitud +1; contador 7->6; un bit del tag",
  "E_TAG|E_TAG|E_LEN|E_TAG|E_TAG", "|".join(HopRx(K0).rx(x) for x in (flip(fx, 0), flip(fx, 1), flip(fx, 3), flip(fx, 11), flip(fx, len(fx) - 1))),
  dem="Los 12 bytes de cabecera estan autenticados: cualquier cambio falla, por longitud o por tag.")
T(G, "GG-09", "Tipo desconocido, truncada y con byte sobrante", "trama valida", "tipo 0x7F; sin el ultimo byte; con un byte mas", "E_TYPE|E_LEN|E_LEN", "|".join(HopRx(K0).rx(x) for x in (b"\x7f" + fx[1:], fx[:-1], fx + b"\x00")))
T(G, "GG-10", "Clave de la otra direccion", "receptor con la clave r2i", "trama i2r", "E_TAG", HopRx(S2["k_enc_r2i"]).rx(fx))
rxo = HopRx(K0); rxo.rx(seal(K0, F_DATA, 0, 5000, b"a"))
T(G, "GG-11", "Fuera de la ventana", "maximo aceptado 5000", "llega el contador 100", "E_REPLAY_OLD", rxo.rx(seal(K0, F_DATA, 0, 100, b"a")))
rk = HopRx(K0); rk.rx(f0, 0); a1 = rk.rx(f1, 10); a2 = rk.rx(seal(K0, F_DATA, 0, 1, b"tardia"), 11); a3 = rk.rx(seal(K0, F_DATA, 0, 2, b"tardia"), 13)
T(G, "GG-12", "Cambio de fase", "fase 0", "trama de fase 1 en t=10; trama de fase 0 en t=11; otra en t=13", "OK|OK|E_PHASE; fase actual 1", "%s|%s|%s; fase actual %d" % (a1, a2, a3, rk.cur))
rk2 = HopRx(K0); bad1 = rk2.rx(flip(f1, len(f1) - 1), 0)
T(G, "GG-13", "Trama falsa con la fase siguiente", "fase 0", "fase 1 con tag invalido", "E_TAG; fase actual 0", "%s; fase actual %d" % (bad1, rk2.cur), dem="Una trama no autenticada no hace avanzar la fase ni borra claves.")
T(G, "GG-14", "Salto de dos fases", "fase 0", "trama de fase 2", "E_PHASE", HopRx(K0).rx(seal(ratchet(K1), F_DATA, 2, 0, b"x")))
T(G, "GG-15", "Limite del contador", "fase 0", "contador = 2^48", "E_COUNTER_LIMIT", HopRx(K0).rx(seal(K0, F_DATA, 0, CTR_LIMIT, b"x")))
S2b = session2(NA, NB, 1, 4, 42, 17, nA, nB, eA, eB, c_A, c_B)
T(G, "GG-16", "Trama de una sesion anterior", "A reinicio: Boot_Counter 42, misma aleatoriedad", "llega una trama de la sesion del arranque 41", "E_TAG; identificadores de sesion distintos: True",
  "%s; identificadores de sesion distintos: %s" % (HopRx(S2b["k_enc_i2r"]).rx(f0), S2b["LSID"] != S2["LSID"]))
T(G, "GG-17", "Carga vacia", "fase 0", "trama de control sin datos", "OK; longitud 28", "%s; longitud %d" % (HopRx(K0).rx(seal(K0, F_CTRL, 0, 3, b"")), len(seal(K0, F_CTRL, 0, 3, b""))))
dh_r = X25519PrivateKey.from_private_bytes(eB).exchange(X25519PublicKey.from_public_bytes(r3.xpub(eA)))
T(G, "GG-18", "Ambos extremos derivan lo mismo", "calculo del respondedor", "ninguno", "mismo dh: True; longitudes HELLO 128, TH 32, LSID 16", "mismo dh: %s; longitudes HELLO %d, TH %d, LSID %d" % (dh_r == S2["dh"], len(S2["HELLO_I"]), len(S2["TH"]), len(S2["LSID"])))

# ----------------------------------------------------------------------------------------------------
tot = sum(len(v["pruebas"]) for v in RES.values()); okc = sum(p["coincide"] for v in RES.values() for p in v["pruebas"])
RES["resumen"] = dict(pruebas_r5=tot, coinciden_con_lo_esperado=okc, por_grupo={k: "%d/%d" % (sum(p["coincide"] for p in v["pruebas"]), len(v["pruebas"])) for k, v in RES.items() if isinstance(v, dict) and "pruebas" in v},
    aviso="'Coincide' = el resultado es el que la especificacion predice, incluidos los casos en que predice que el ataque FUNCIONA.",
    resultados_anteriores=dict(ronda_4=r4.RES["resumen"], nota="kkuet_vectors_r4.json se conserva sin cambios; este script reejecuta la ronda 4 al importarla."),
    historial_de_fallos_en_la_primera_ejecucion=[
        "R4 G1-04: prevision erronea (cayo por RCT, no por APT); se anadio G1-04b",
        "R4 G4-11: prevision erronea (PROVISIONAL, no CONFIRMADO, con n=3); se anadio G4-11b",
        "R4 G3-01/02/09: metrica esperada mal calculada",
        "R5 GB-11: prevision erronea; no previ que un testigo honesto que pierde su flash queda marcado como inconsistente por su propio recibo",
        "R5 GD-01/03/04/05/08/09: ERROR DE CODIGO en la referencia (desplazamiento del firmante 90..121 en lugar de 58..89 al verificar la declaracion); 6 pruebas daban R21; corregido"],
    pruebas_r4_sustituidas=["G1-11 (DEGRADED sin plazo): sustituida por GC-02 a GC-04", "G4-01 a G4-13 (testigos con ACK sin firma): sustituidas por GB-01 a GB-15",
                            "G3-01 a G3-10 (desafio solo al penultimo firmante): ampliadas por GD-01 a GD-09"])
json.dump(RES, sys.stdout, indent=1, ensure_ascii=False)
