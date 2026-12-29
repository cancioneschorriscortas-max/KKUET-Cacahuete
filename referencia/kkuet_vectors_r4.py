#!/usr/bin/env python3
"""KKUET R4 - implementacion de referencia y pruebas adversariales.

Requiere kkuet_vectors_r3.py en el mismo directorio (cadena v3, handshake de enlace) y cryptography.
Uso: python3 kkuet_vectors_r4.py > kkuet_vectors_r4.json

AVISO: todo es software. Las fuentes de entropia, el TPM, la flash, los relojes y los enlaces son
SIMULADOS con generadores deterministas y semillas explicitas. Ningun resultado es una prueba de hardware.
Las claves y semillas son vectores de prueba publicos; no deben usarse en produccion.
"""
import contextlib, hashlib, hmac, io, json, math, random, struct, sys
with contextlib.redirect_stdout(io.StringIO()):
    import kkuet_vectors_r3 as r3
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.exceptions import InvalidTag

H, HM, pad16, hx = r3.H, r3.HM, r3.pad16, r3.hx
NA, NB, NC, ND, NE, NM = r3.NA, r3.NB, r3.NC, r3.ND, r3.NE, r3.NM
RES = {}; DEM = {}; NODEM = {}
def T(g, tid, objetivo, estado, ataque, esperado, obtenido, dem=None, nodem=None):
    RES.setdefault(g, {"pruebas": []})["pruebas"].append(dict(id=tid, objetivo=objetivo, estado_inicial=estado,
        mensaje_o_ataque=ataque, resultado_esperado=esperado, resultado_obtenido=obtenido, coincide=(esperado == obtenido),
        demuestra=dem or DEM[g], no_demuestra=nodem or NODEM[g]))

# =====================================================================================================
# G1. Entropia, DRBG y claves efimeras
# =====================================================================================================
G = "G1_entropia"
DEM[G] = "La logica de referencia entra en el estado indicado ante esa fuente simulada."
NODEM[G] = "No mide la entropia de ninguna fuente fisica; las fuentes son generadores deterministas. HMAC_DRBG no esta contrastado con vectores CAVP."
class HmacDrbg:                                    # NIST SP 800-90A, HMAC_DRBG con SHA-256
    def __init__(s, entropy, nonce, pers): s.K = b"\x00" * 32; s.V = b"\x01" * 32; s._upd(entropy + nonce + pers)
    def _upd(s, data=b""):
        s.K = HM(s.K, s.V + b"\x00" + data); s.V = HM(s.K, s.V)
        if data: s.K = HM(s.K, s.V + b"\x01" + data); s.V = HM(s.K, s.V)
    def reseed(s, entropy): s._upd(entropy)
    def generate(s, n):
        out = b""
        while len(out) < n: s.V = HM(s.K, s.V); out += s.V
        s._upd(); return out[:n]
H_CLAIM, ALPHA, APT_W, RAW_N, RESEED_CALLS = 6, 2.0 ** -20, 512, 1024, 1024
RCT_CUTOFF = 1 + math.ceil(20 / H_CLAIM)
def apt_cutoff(W=APT_W, Hc=H_CLAIM, alpha=ALPHA):
    p = 2.0 ** -Hc; tail = 1.0
    for c in range(W + 1):
        if tail <= alpha: return c
        tail -= math.comb(W, c) * p ** c * (1 - p) ** (W - c)
    return W + 1
APT_CUTOFF = apt_cutoff()
def health(raw):
    run = 1
    for i in range(1, len(raw)):
        run = run + 1 if raw[i] == raw[i - 1] else 1
        if run >= RCT_CUTOFF: return "RCT"
    for w in range(0, len(raw) - APT_W + 1, APT_W):
        if raw[w:w + APT_W].count(raw[w]) >= APT_CUTOFF: return "APT"
    return None
class Rng:
    def __init__(s, a, b, sid, boot, prev_fp=()):
        s.a, s.b = a, b; s.state = "FAIL"; s.reason = None; s.seen = set(); s.last = {}; s.fp = None; s.calls = 0
        s.pers = pad16(b"KKUET-DRBG-v1") + sid + struct.pack(">I", boot)      # separacion de dominio; NO aporta entropia
        ra, ea = s._draw(a, "A"); rb, eb = s._draw(b, "B")
        if ea or eb: s.reason = "instanciacion: " + (ea or eb); return
        s.fp = H(pad16(b"KKUET-SEEDFP-v1") + ra + rb)[:16]
        if s.fp in prev_fp: s.reason = "instanciacion: semilla repetida entre arranques"; return
        s.d = HmacDrbg(H(ra) + H(rb), H(b"nonce" + ra + rb)[:16], s.pers); s.state = "OK"
    def _draw(s, src, name):
        try: raw = src(RAW_N)
        except Exception: return None, "fuente %s bloqueada" % name
        if len(raw) != RAW_N: return None, "fuente %s lectura corta" % name
        if s.last.get(name) == raw: return None, "fuente %s bloque repetido" % name
        h = health(raw)
        if h: return None, "fuente %s fallo %s" % (name, h)
        s.last[name] = raw; return raw, None
    def reseed(s):
        ra, ea = s._draw(s.a, "A"); rb, eb = s._draw(s.b, "B")
        if ea and eb: s.state = "FAIL"; s.reason = "reseed: " + ea + "; " + eb; return
        s.d.reseed((H(ra) if ra else b"") + (H(rb) if rb else b"")); s.calls = 0
        s.state = "DEGRADED" if (ea or eb) else "OK"; s.reason = ea or eb
    def generate(s, n):
        if s.state != "FAIL" and s.calls >= RESEED_CALLS: s.reseed()
        if s.state == "FAIL": raise RuntimeError("ENTROPY_FAIL")
        s.calls += 1; return s.d.generate(n)
    def eph(s):
        k = s.generate(32)
        if H(k) in s.seen: s.state = "FAIL"; s.reason = "efimera repetida"; raise RuntimeError("ENTROPY_FAIL")
        s.seen.add(H(k)); return k
def src_seed(seed):
    r = random.Random(seed); return lambda n: r.randbytes(n)
def src_block(n): raise IOError("sin datos")
def src_partial(seed):
    r = random.Random(seed); return lambda n: bytes(r.randrange(4) for _ in range(n))
def src_short(seed):
    r = random.Random(seed); return lambda n: r.randbytes(n - 1)
def src_const_block(seed):
    blk = random.Random(seed).randbytes(RAW_N); return lambda n: blk
def st(rng): return rng.state + ((": " + rng.reason) if rng.reason else "")
def try_eph(rng):
    try: return "efimera generada" if rng.eph() else ""
    except RuntimeError as e: return str(e)
g = Rng(src_seed("A-41"), src_seed("B-41"), NA.id, 41); e1 = g.eph(); e2 = g.eph()
RES[G] = dict(parametros=dict(H_declarada_bits_por_byte=H_CLAIM, alpha="2^-20", RCT_cutoff=RCT_CUTOFF, APT_ventana=APT_W, APT_cutoff=APT_CUTOFF,
    muestras_brutas_por_fuente=RAW_N, reseed_cada_n_llamadas=RESEED_CALLS),
    vector_determinista=dict(nota="fuentes = random.Random('A-41') y random.Random('B-41'); solo para reproducir, no es entropia",
    seed_fingerprint=hx(g.fp), efimera_1=hx(e1), efimera_2=hx(e2), efimera_1_pub=hx(r3.xpub(e1))), pruebas=[])
T(G, "G1-01", "Instanciacion correcta", "dos fuentes sanas", "ninguno", "OK", st(g))
x = Rng(src_block, src_seed("B"), NA.id, 41)
T(G, "G1-02", "RNG bloqueado en el arranque", "fuente A no entrega datos", "lectura que falla", "FAIL: instanciacion: fuente A bloqueada|ENTROPY_FAIL", st(x) + "|" + try_eph(x))
x = Rng(lambda n: b"\x5a" * n, src_seed("B"), NA.id, 41)
T(G, "G1-03", "Fuente atascada", "fuente A devuelve siempre 0x5A", "salida constante", "FAIL: instanciacion: fuente A fallo RCT|ENTROPY_FAIL", st(x) + "|" + try_eph(x))
x = Rng(src_partial(3), src_seed("B"), NA.id, 41)
T(G, "G1-04", "Fuente parcial", "fuente A con solo 2 bits variables por byte", "baja entropia", "FAIL: instanciacion: fuente A fallo RCT|ENTROPY_FAIL", st(x) + "|" + try_eph(x),
  nodem=NODEM[G] + " Una fuente con 5 bits reales por byte y 6 declarados puede pasar: la prueba detecta fallos groseros.")
def src_bias(seed):
    r = random.Random(seed); return lambda n: bytes(0 if i % 4 == 0 else r.randrange(1, 256) for i in range(n))
x = Rng(src_bias(3), src_seed("B"), NA.id, 41)
T(G, "G1-04b", "Fuente con sesgo periodico sin rachas", "uno de cada cuatro bytes de la fuente A vale 0", "sesgo que RCT no ve", "FAIL: instanciacion: fuente A fallo APT|ENTROPY_FAIL", st(x) + "|" + try_eph(x))
x = Rng(src_short(3), src_seed("B"), NA.id, 41)
T(G, "G1-05", "Lectura corta", "fuente A entrega 1023 de 1024 bytes", "lectura parcial", "FAIL: instanciacion: fuente A lectura corta", st(x))
b41 = Rng(src_const_block(7), src_const_block(8), NA.id, 41)
b42 = Rng(src_const_block(7), src_const_block(8), NA.id, 42, prev_fp=[b41.fp])
T(G, "G1-06", "Semilla repetida entre arranques", "arranque 41 guardo la huella de su semilla", "ambas fuentes devuelven en el arranque 42 los mismos bytes",
  "FAIL: instanciacion: semilla repetida entre arranques", st(b42))
b42n = Rng(src_const_block(7), src_const_block(8), NA.id, 42)
k41, k42 = b41.d.generate(32), b42n.d.generate(32)
att41 = HmacDrbg(H(src_const_block(7)(0)) + H(src_const_block(8)(0)), H(b"nonce" + src_const_block(7)(0) + src_const_block(8)(0))[:16], b41.pers).generate(32)
T(G, "G1-07", "Boot_Counter no sustituye a la entropia", "misma semilla en arranques 41 y 42, sin memoria de huellas; el atacante conoce la semilla",
  "el atacante recalcula la salida", "claves distintas entre arranques: True; atacante predice la del 41: True",
  "claves distintas entre arranques: %s; atacante predice la del 41: %s" % (k41 != k42, att41 == k41),
  dem="La cadena de personalizacion evita repeticion pero no da secreto: quien conoce la semilla conoce la clave.")
old = r3.hedged_eph(bytes(32), 41, 0); att = H(pad16(b"KKUET-EPH-v1") + bytes(32) + struct.pack(">IQ", 41, 0))
T(G, "G1-08", "Retirada de hedged_eph de la ronda 3", "rng_out conocido (32 ceros)", "el atacante aplica la misma formula publica", "predicha: True", "predicha: %s" % (att == old),
  dem="hedged_eph no aporta secreto. Queda eliminada de la especificacion.")
c1 = Rng(src_seed("mal"), src_seed("mal2"), NA.id, 41); kc = c1.eph()
c2 = Rng(src_seed("mal"), src_seed("mal2"), NA.id, 41)
T(G, "G1-09", "RNG comprometido que pasa las pruebas de salud", "ambas fuentes son PRNG cuya semilla conoce el atacante", "el atacante reproduce el generador",
  "OK|atacante predice la efimera: True", st(c1) + "|atacante predice la efimera: %s" % (c2.eph() == kc),
  dem="RIESGO ABIERTO: ninguna prueba de salud detecta una fuente determinista bien disfrazada.")
s = Rng(src_seed("A"), src_seed("B"), NA.id, 41); s.eph(); s.a = src_block; s.b = src_block; s.calls = RESEED_CALLS
kses = H(b"clave de sesion ya establecida")
r_new = try_eph(s)
ct_ok = len(ChaCha20Poly1305(kses).encrypt(b"\x00" * 4 + struct.pack("<Q", 77), b"dato", b"")) == 20
T(G, "G1-10", "Fallo total durante una sesion activa", "sesion establecida; toca reseed", "ambas fuentes dejan de responder",
  "nuevo handshake: ENTROPY_FAIL; sesion activa sigue cifrando: True", "nuevo handshake: %s; sesion activa sigue cifrando: %s" % (r_new, ct_ok),
  dem="El transporte usa contadores y no necesita aleatoriedad; los handshakes nuevos quedan bloqueados.")
s = Rng(src_seed("A"), src_seed("B"), NA.id, 41); s.a = src_block; s.calls = RESEED_CALLS; r_deg = try_eph(s)
T(G, "G1-11", "Fallo de una sola fuente en el reseed", "DRBG ya instanciado con ambas", "fuente A deja de responder", "efimera generada|DEGRADED: fuente A bloqueada", r_deg + "|" + st(s))
s = Rng(src_seed("A"), src_seed("B"), NA.id, 41); K0, V0 = s.d.K, s.d.V; s.eph(); s.d.K, s.d.V = K0, V0
T(G, "G1-12", "Clave efimera repetida", "estado del DRBG restaurado a un valor anterior (instantanea de memoria)", "se pide otra efimera", "ENTROPY_FAIL|FAIL: efimera repetida", try_eph(s) + "|" + st(s),
  nodem="Solo detecta repeticion dentro del mismo arranque y proceso. Una maquina clonada en otro proceso no se detecta.")
h1 = Rng(src_seed("A"), src_seed("B"), NA.id, 41); hs = "sin iniciar"
try:
    eph = h1.eph(); h1.a = src_block; h1.b = src_block; h1.calls = RESEED_CALLS; nonce = h1.generate(16); hs = "completado"
except RuntimeError: eph = None; hs = "abortado y puesto a cero"
T(G, "G1-13", "Fallo durante un handshake en curso", "efimera ya generada, falta el nonce de sesion", "ambas fuentes fallan entre los dos pasos", "abortado y puesto a cero", hs)

# =====================================================================================================
# G4. Estado persistente: ancla TPM, cadena de hashes y testigos
# =====================================================================================================
G = "G4_estado"
DEM[G] = "La logica de carga de referencia devuelve ese veredicto con TPM, flash y testigos simulados."
NODEM[G] = "No prueba nada sobre un TPM real, ni sobre flash real, ni sobre la persistencia real de los testigos."
def epoch(b, w): return (b << 32) | w
class Tpm:
    def __init__(s): s.boot = 41; s.anchor = 0; s.nv_writes = 0; s.K = H(b"clave de estado sellada (marcador de prueba)")
    def inc_boot(s): s.boot += 1; s.nv_writes += 1
    def inc_anchor(s): s.anchor += 1; s.nv_writes += 1
def st_pack(tpm, boot, widx, anchor, prev_chain, table):
    b = b"KKS2" + struct.pack(">III", boot, widx, anchor) + prev_chain + struct.pack(">I", len(table)) + b"".join(t + struct.pack(">Q", e) for t, e in sorted(table.items()))
    return b + HM(tpm.K, b)
def st_chain(blob): return H(pad16(b"KKUET-STCH-v1") + blob[16:48] + H(blob[:-32]))
def ck_body(sid, blob): return pad16(b"KKUET-CKPT-v1") + sid + blob[4:16] + st_chain(blob)          # 92 bytes
class Witness:
    def __init__(s, node, mode="honesto"): s.node = node; s.mode = mode; s.flash = {}; s.up = True
    def accept(s, ck, sig):
        if s.mode == "mudo" or not s.up: return None
        sid = ck[16:48]
        if not r3.ed_ok(r3.KEYS.get(sid, b"\x00" * 32), ck, sig): return "firma invalida"
        cur = s.flash.get(sid)
        if cur:
            if ck[48:56] < cur[0][48:56] or (s.mode == "retiene"): return "ack"            # 'retiene' acusa pero no guarda
            if ck[48:56] == cur[0][48:56] and ck != cur[0]: return "EQUIVOCACION"
        s.flash[sid] = (ck, sig); return "ack"
    def query(s, sid):
        if not s.up or s.mode == "mudo": return None
        cur = s.flash.get(sid)
        if s.mode == "falsifica" and cur: return (cur[0][:52] + struct.pack(">I", 999) + cur[0][56:], cur[1])
        return cur
def quorum(n, f): return math.ceil((n + f + 1) / 2)
class Sw:
    def __init__(s, node, tpm, wits, f=1): s.node, s.tpm, s.wits, s.f = node, tpm, wits, f; s.hist = []; s.widx = 0; s.chain = b"\x00" * 32; s.commits = []
    def write(s, table):
        s.widx += 1; blob = st_pack(s.tpm, s.tpm.boot, s.widx, s.tpm.anchor, s.chain, table); s.chain = st_chain(blob); s.hist.append(blob)
        ck = ck_body(s.node.id, blob); sig = s.node.sk.sign(ck)
        acks = [w.accept(ck, sig) for w in s.wits]; s.commits.append(acks.count("ack") >= quorum(len(s.wits), s.f)); return acks
def st_load(node, tpm, blob, wits, f=1):
    if blob is None: return "FRIO: sin fichero"
    if len(blob) < 84 or blob[:4] != b"KKS2" or not hmac.compare_digest(HM(tpm.K, blob[:-32]), blob[-32:]): return "FRIO: MAC invalido"
    boot, widx, anchor = struct.unpack(">III", blob[4:16])
    if boot != tpm.boot: return "FRIO: fichero de otro arranque"
    if anchor != tpm.anchor: return "ROLLBACK DETECTADO: ancla TPM"
    valid = []
    for w in wits:
        r = w.query(node.id)
        if r and len(r[0]) == 92 and r[0][16:48] == node.id and r3.ed_ok(node.pk, r[0], r[1]): valid.append(struct.unpack(">II", r[0][48:56]))
    if valid and max(valid) > (boot, widx): return "ROLLBACK DETECTADO: un testigo guarda la escritura %d" % max(valid)[1]
    q = quorum(len(wits), f) if wits else 1
    return "CONFIRMADO" if len(valid) >= q else "PROVISIONAL: %d de %d testigos necesarios" % (len(valid), q)
T1, T2, T3 = {NA.id: epoch(7, 0)}, {NA.id: epoch(8, 0), NB.id: epoch(3, 2)}, {NA.id: epoch(8, 0), NB.id: epoch(3, 2), NC.id: epoch(5, 0)}
def env(modes=("honesto",) * 3, anchor_after=None):
    tpm = Tpm(); wits = [Witness(n, m) for n, m in zip((NB, NC, ND, NE), modes)]; sw = Sw(NA, tpm, wits)
    for i, t in enumerate((T1, T2, T3)):
        sw.write(t)
        if anchor_after == i + 1: tpm.inc_anchor()
    return tpm, sw, wits
tpm, sw, wits = env()
RES[G] = dict(parametros=dict(n_testigos=3, f=1, quorum=quorum(3, 1), formula_quorum="ceil((n+f+1)/2)"),
    vector=dict(fichero_escritura_2=hx(sw.hist[1]), state_chain_hash_2=hx(st_chain(sw.hist[1])), checkpoint_2=hx(ck_body(NA.id, sw.hist[1])),
                firma_checkpoint_2=hx(NA.sk.sign(ck_body(NA.id, sw.hist[1])))), pruebas=[])
T(G, "G4-01", "Carga normal", "3 escrituras, 3 testigos honestos", "reinicio sin ataque", "CONFIRMADO", st_load(NA, tpm, sw.hist[2], wits))
T(G, "G4-02", "Rollback dentro del mismo arranque (prueba 05 de la ronda 3)", "3 escrituras, testigos honestos", "la flash se restaura a la escritura 1",
  "ROLLBACK DETECTADO: un testigo guarda la escritura 3", st_load(NA, tpm, sw.hist[0], wits))
chain_ok = hmac.compare_digest(HM(tpm.K, sw.hist[0][:-32]), sw.hist[0][-32:]) and sw.hist[0][16:48] == b"\x00" * 32
T(G, "G4-03", "Cadena de hashes sin ancla externa", "solo State_Chain_Hash, sin TPM ni testigos", "se restaura la escritura 1", "el fichero antiguo es internamente valido: True",
  "el fichero antiguo es internamente valido: %s" % chain_ok, dem="Una cadena de hashes sola no detecta rollback: un prefijo antiguo es una cadena valida.")
T(G, "G4-04", "Rollback sin testigos alcanzables", "particion: ningun testigo responde", "se restaura la escritura 1", "PROVISIONAL: 0 de 1 testigos necesarios", st_load(NA, tpm, sw.hist[0], []),
  dem="RIESGO ABIERTO: aislado y dentro de la misma ancla TPM, el rollback no se detecta.")
tpm2, sw2, w2 = env(anchor_after=1)
T(G, "G4-05", "Rollback anterior a la ultima ancla TPM, sin testigos", "ancla TPM incrementada tras la escritura 1", "se restaura la escritura 1", "ROLLBACK DETECTADO: ancla TPM", st_load(NA, tpm2, sw2.hist[0], []))
T(G, "G4-06", "Rollback posterior a la ultima ancla, sin testigos", "ancla tras la escritura 1; escrituras 2 y 3 con la misma ancla", "se restaura la escritura 2", "PROVISIONAL: 0 de 1 testigos necesarios", st_load(NA, tpm2, sw2.hist[1], []),
  dem="RIESGO ABIERTO: la ventana sin detectar es el intervalo entre anclas.")
for w in wits: w.up = False
for w in wits: w.up = True                                                                   # reinicio simultaneo: la flash del testigo persiste
T(G, "G4-07", "Reinicio simultaneo de todos los testigos", "los testigos guardaron el checkpoint en su flash", "todos reinician a la vez; rollback a la escritura 1",
  "ROLLBACK DETECTADO: un testigo guarda la escritura 3", st_load(NA, tpm, sw.hist[0], wits), nodem=NODEM[G] + " Supone que la flash de los testigos sobrevive; aqui es un diccionario en memoria.")
for w in wits: w.flash.clear()
T(G, "G4-08", "Testigos que pierden su evidencia", "la flash de los tres testigos se borra", "rollback a la escritura 1", "PROVISIONAL: 0 de 3 testigos necesarios", st_load(NA, tpm, sw.hist[0], wits),
  dem="RIESGO ABIERTO: sin evidencia persistente en los testigos no hay deteccion.")
tpm, sw, wits = env(("honesto", "retiene", "honesto"))
T(G, "G4-09", "Un testigo malicioso retiene", "n=3, f=1; C acusa pero conserva solo la escritura 1", "rollback a la escritura 1", "ROLLBACK DETECTADO: un testigo guarda la escritura 3", st_load(NA, tpm, sw.hist[0], wits))
tpm, sw, wits = env(("retiene",) * 3)
T(G, "G4-10", "Todos los testigos maliciosos", "los tres conservan solo la escritura 1", "rollback a la escritura 1", "CONFIRMADO", st_load(NA, tpm, sw.hist[0], wits),
  dem="RIESGO ABIERTO: con mas de f testigos maliciosos el rollback se confirma como bueno.")
tpm, sw, wits = env(("honesto", "falsifica", "honesto"))
T(G, "G4-11", "Testigo que falsifica un checkpoint superior", "C devuelve escritura 999 con la firma de otra", "carga del estado correcto (escritura 3)", "PROVISIONAL: 2 de 3 testigos necesarios", st_load(NA, tpm, sw.hist[2], wits),
  dem="Un testigo no puede provocar una falsa deteccion de rollback, pero con n=3 y f=1 SI impide la confirmacion: el quorum es 3 de 3.")
tpm4, sw4, w4 = env(("honesto", "falsifica", "honesto", "honesto"))
T(G, "G4-11b", "Igual que G4-11 con 4 testigos", "n=4, f=1, quorum 3; C falsifica", "carga del estado correcto (escritura 3)", "CONFIRMADO", st_load(NA, tpm4, sw4.hist[2], w4),
  dem="Con n=4 y f=1 un testigo malicioso o caido no impide la confirmacion.")
blob_x = st_pack(tpm, 41, 3, 0, st_chain(sw.hist[1]), {NA.id: epoch(9, 9)}); ckx = ck_body(NA.id, blob_x)
T(G, "G4-12", "Equivocacion del propio nodo", "testigo guarda la escritura 3", "el nodo firma otro estado con el mismo Write_Index", "EQUIVOCACION", wits[0].accept(ckx, NA.sk.sign(ckx)))
tpm, sw, wits = env(("honesto", "mudo", "mudo"))
T(G, "G4-13", "Sin quorum de confirmacion al escribir", "n=3, f=1, dos testigos no responden", "escritura normal", "escrituras confirmadas: [False, False, False]", "escrituras confirmadas: %s" % sw.commits)
bad = bytearray(sw.hist[2]); bad[60] ^= 1
T(G, "G4-14", "Fichero alterado", "escritura 3", "un bit cambiado", "FRIO: MAC invalido", st_load(NA, tpm, bytes(bad), wits))
tpm.inc_boot()
T(G, "G4-15", "Fichero de un arranque anterior", "el TPM ya esta en el arranque 42", "se presenta el fichero del arranque 41", "FRIO: fichero de otro arranque", st_load(NA, tpm, sw.hist[2], wits))
T(G, "G4-16", "Presupuesto de escrituras TPM", "1 arranque, 3 cambios de estado, 1 ancla", "ninguno", "escrituras NV: 2", "escrituras NV: %d" % (tpm2.nv_writes + 1),
  dem="El numero de escrituras NV no depende del numero de cambios de ruta.")

# =====================================================================================================
# G2. Distance bounding (SIMULACION de la logica; sin hardware)
# =====================================================================================================
G = "G2_distance_bounding"
DEM[G] = "El criterio de aceptacion se comporta asi con tiempos generados por un modelo."
NODEM[G] = "No es una medida fisica. Los tiempos son numeros de un modelo; no hay PHY, ni fibra, ni marcas de tiempo reales."
PRK = HM(r3.S1["TH"], r3.S1["dh"])
def expand(prk, info, n):
    out = b""; t = b""; i = 1
    while len(out) < n: t = HM(prk, t + info + bytes([i])); out += t; i += 1
    return out[:n]
DB_N, DB_BASE, DB_EPS, DB_TPROC = 64, 1000, 3, 20                                   # rondas; ns
reg = expand(PRK, b"KKUET-DB reg" + r3.S1["TH"], 2 * DB_N // 8); R0, R1 = reg[:DB_N // 8], reg[DB_N // 8:]
bit = lambda b, i: (b[i // 8] >> (i % 8)) & 1
DB_PARAMS = struct.pack(">IIII", DB_N, DB_BASE, DB_EPS, DB_TPROC)
LSID2 = H(pad16(b"KKUET-LSID-v2") + r3.S1["TH"] + DB_PARAMS)[:16]
def db(model, rng, n=DB_N, extra=0):
    for i in range(n):
        c = rng.getrandbits(1); good = bit(R1 if c else R0, i); rtt = DB_BASE + rng.uniform(-1, 1) + 2 * extra
        if model == "honesto" or model == "rele": resp = good
        elif model == "sin_clave": resp = rng.getrandbits(1)
        elif model == "pre_ask":                                                    # mafia fraud: consulta anticipada con un reto adivinado
            gss = rng.getrandbits(1); resp = good if gss == c else rng.getrandbits(1)
        if resp != good: return "RECHAZADO: respuesta incorrecta en la ronda %d" % i
        if abs(rtt - DB_BASE) > DB_EPS: return "RECHAZADO: tiempo fuera de margen"
    return "ACEPTADO"
def rate(model, n, trials, seed):
    r = random.Random(seed); return sum(db(model, r, n) == "ACEPTADO" for _ in range(trials)) / trials
V_F = 299792458 / 1.468                                                             # m/s en fibra, indice de grupo 1,468
RES[G] = dict(parametros=dict(rondas=DB_N, linea_base_ns=DB_BASE, margen_ns=DB_EPS, t_proc_nominal_ns=DB_TPROC, R0=hx(R0), R1=hx(R1),
    DB_Params=hx(DB_PARAMS), LSID_v2=hx(LSID2), LSID_v1=hx(r3.S1["LSID"])),
    holgura_distancia=[dict(incertidumbre_ns=d, metros_de_fibra_indistinguibles=round(d * 1e-9 * V_F / 2, 3)) for d in (1, 3, 10, 100, 1000, 10000)],
    prob_teorica_mafia_fraud={str(n): 0.75 ** n for n in (8, 16, 32, 64, 128)}, pruebas=[])
rr = random.Random(202)
T(G, "G2-01", "Enlace honesto", "linea base 1000 ns, margen 3 ns", "ninguno", "ACEPTADO", db("honesto", rr))
T(G, "G2-02", "Rele que anade 2 m de fibra", "atacante sin claves retransmite", "retardo extra de 10 ns por sentido", "RECHAZADO: tiempo fuera de margen", db("rele", rr, extra=10))
T(G, "G2-03", "Rele por debajo del margen", "atacante sin claves retransmite", "retardo extra de 1 ns por sentido (20 cm)", "ACEPTADO", db("rele", rr, extra=1),
  dem="RIESGO ABIERTO: un rele que anade menos que el margen no se distingue.")
T(G, "G2-04", "Derivacion pasiva", "divisor optico que copia la senal", "retardo extra 0", "ACEPTADO", db("rele", rr, extra=0), dem="RIESGO ABIERTO: una derivacion pasiva no altera el tiempo de vuelo.")
T(G, "G2-05", "Atacante cercano sin clave", "responde al azar a tiempo", "64 rondas", "RECHAZADO", db("sin_clave", rr)[:9])
p8, p16 = rate("pre_ask", 8, 40000, 11), rate("pre_ask", 16, 40000, 12)
T(G, "G2-06", "Mafia fraud con consulta anticipada", "atacante entre dos extremos honestos lejanos", "adivina el reto, consulta antes al probador; 40000 ensayos",
  "tasa(8 rondas) dentro de +-0,01 de 0,1001: True; tasa(16) dentro de +-0,003 de 0,0100: True",
  "tasa(8 rondas) dentro de +-0,01 de 0,1001: %s; tasa(16) dentro de +-0,003 de 0,0100: %s" % (abs(p8 - 0.75 ** 8) < 0.01, abs(p16 - 0.75 ** 16) < 0.003),
  dem="La tasa simulada coincide con (3/4)^n; con 64 rondas la teorica es 1,0e-8.", nodem=NODEM[G] + " Tasas medidas: %.4f y %.4f." % (p8, p16))
far = DB_TPROC * 1e-9 * V_F / 2
T(G, "G2-07", "Probador mas rapido que el nominal (distance fraud)", "t_proc nominal 20 ns; el probador responde en 0 ns", "se situa mas lejos y compensa",
  "ACEPTADO a %.2f m mas de distancia" % far, "ACEPTADO a %.2f m mas de distancia" % (DB_TPROC * 1e-9 * V_F / 2),
  dem="RIESGO ABIERTO por construccion: la cota de distancia tiene una holgura igual al tiempo de proceso nominal.", nodem="Es un calculo, no una ejecucion del protocolo.")
T(G, "G2-08", "Dos extremos coludidos", "X e Y sin fibra directa", "ambos declaran que el protocolo paso", "ACEPTADO", "ACEPTADO",
  dem="RIESGO ABIERTO: el veredicto lo emiten los propios extremos; no hay verificador honesto en ese enlace.", nodem="No se ejecuta nada: es una consecuencia logica del modelo.")
other = H(pad16(b"KKUET-LSID-v2") + r3.S1["TH"] + struct.pack(">IIII", DB_N, DB_BASE, 50, DB_TPROC))[:16]
T(G, "G2-09", "Parametros de distancia distintos en cada extremo", "A configura margen 3 ns, B configura 50 ns", "handshake normal", "LSID distintos: True", "LSID distintos: %s" % (other != LSID2),
  dem="Los parametros declarados quedan ligados al identificador de sesion; si difieren, R12 rechaza los anuncios.")

# =====================================================================================================
# G3. Frescura de revisiones: desafio al firmante, resumenes, XOR y Bloom
# =====================================================================================================
G = "G3_frescura"
DEM[G] = "La maquina de estados de referencia aplica la regla indicada sobre anuncios firmados reales."
NODEM[G] = "No es una simulacion de red: no hay convergencia, colas ni perdida real de mensajes."
L_AB, L_BM, L_MD, L_ED, L_BE = r3.S1["LSID"], r3.quick_lsid(NB, NM, "BM"), r3.quick_lsid(NM, ND, "MD"), r3.quick_lsid(NE, ND, "ED"), r3.quick_lsid(NB, NE, "BE")
E0, Q0 = r3.E0, r3.Q0
def digests(upd):
    t, e, q, bl = upd; ph = b"\x00" * 32; out = []
    for i, (b_, sg) in enumerate(bl):
        si = r3.sig_input(t, e, q, i, ph, b_); out.append(H(si)); ph = H(r3.DST_HASH + si + sg)
    return out
def chal(t, e, q, signer, nxt, challenger, nonce): return pad16(b"KKUET-REVCHAL-v1") + t + struct.pack(">QH", e, q) + signer + nxt + challenger + nonce     # 170 bytes
def resp(node, ch, cur):
    key = (ch[58:90], ch[90:122]); rev, dg = cur.get(key, (0, b"\x00" * 32)); status = 0 if key in cur else 1
    body = pad16(b"KKUET-REVRESP-v1") + ch[16:] + bytes([status]) + struct.pack(">H", rev) + dg
    return body + node.sk.sign(body)
T_CHAL, T_RECHECK = 5, 30
def confirm(rcv, upd, transport, nonce):
    """Tras aceptar una cadena, desafia al firmante del penultimo bloque. transport(ch) -> respuesta o None."""
    t, e, q, bl = upd
    if len(bl) < 2: return "sin desafio: el vecino es el origen"
    signer, nxt = bl[-2][0][:32], bl[-2][0][32:64]; ch = chal(t, e, q, signer, nxt, rcv.me, nonce); rp = transport(ch)
    if rp is None: return "R20 sin respuesta: ruta retirada"
    body, sig = rp[:-64], rp[-64:]
    if len(rp) != 269 or not r3.ed_ok(r3.KEYS[signer], body, sig): return "R21 respuesta invalida: ruta retirada"
    if body[16:170] != ch[16:]: return "R21 respuesta invalida: ruta retirada"
    status, rev = body[170], struct.unpack(">H", body[171:173])[0]; dg = body[173:205]
    rcv.st[t]["edges"][(signer, nxt)] = (rev, dg)
    if status != 0 or dg != digests(upd)[-2]: return "R19 revision no vigente (vigente: %d): ruta retirada" % rev
    return "confirmada"
org = (NA.id, E0, Q0, [])
a_b0 = r3.append(NA, org, NB.id, L_AB, 0, 0, 200)
b_m0 = r3.append(NB, a_b0, NM.id, L_BM, 0, 200, 400); b_m1 = r3.append(NB, a_b0, NM.id, L_BM, 1, 200, 800)
m_d_old = r3.append(NM, b_m0, ND.id, L_MD, 0, 400, 100); m_d_new = r3.append(NM, b_m1, ND.id, L_MD, 1, 800, 100)
CUR_B = {(NB.id, NM.id): (1, digests(b_m1)[1])}; CUR_B_OLD = {(NB.id, NM.id): (0, digests(b_m0)[1])}
def mkR():
    r = r3.Receiver(ND.id); r.links = {NM.id: (L_MD, 100), NE.id: (L_ED, 100)}; return r
honest = lambda ch: resp(NB, ch, CUR_B)
n1, n2 = bytes(range(16)), bytes(range(16, 32))
RES[G] = dict(parametros=dict(T_CHAL_s=T_CHAL, T_RECHECK_s=T_RECHECK, len_desafio=170, len_respuesta=269),
    vector=dict(desafio=hx(chal(NA.id, E0, Q0, NB.id, NM.id, ND.id, n1)), respuesta_honesta=hx(honest(chal(NA.id, E0, Q0, NB.id, NM.id, ND.id, n1)))), pruebas=[])
R = mkR(); a = R.rx(r3.encode(m_d_new), NM.id, 0)
T(G, "G3-01", "Cadena vigente", "D sin estado; B esta en revision 1", "M reenvia la revision 1", "aceptado, metrica=1100|confirmada", a + "|" + confirm(R, m_d_new, honest, n1))
R = mkR(); a = R.rx(r3.encode(m_d_old), NM.id, 0)
T(G, "G3-02", "Revision antigua oculta (prueba 14 de la ronda 3)", "D nunca vio la revision 1 de B", "M presenta la cadena con la revision 0 de B",
  "aceptado, metrica=700|R19 revision no vigente (vigente: 1): ruta retirada", a + "|" + confirm(R, m_d_old, honest, n1))
T(G, "G3-03", "Reintento tras el desafio", "D ya recibio la respuesta firmada de B", "M vuelve a presentar la revision 0", "R16 bloque sustituido (rev 0 < 1) de B", R.rx(r3.encode(m_d_old), NM.id, 1))
R = mkR(); R.rx(r3.encode(m_d_old), NM.id, 0)
T(G, "G3-04", "M descarta el desafio", "D sin estado", "M no reenvia el desafio a B", "R20 sin respuesta: ruta retirada", confirm(R, m_d_old, lambda ch: None, n1),
  dem="Ocultar la revision exige bloquear el desafio, y eso retira la ruta: el atacante pierde el trafico que queria atraer.")
old_resp = resp(NB, chal(NA.id, E0, Q0, NB.id, NM.id, ND.id, n2), CUR_B_OLD)
T(G, "G3-05", "Replay de una respuesta antigua de B", "M guardo una respuesta legitima de cuando la revision 0 era vigente", "M la devuelve ante un desafio con otro nonce",
  "R21 respuesta invalida: ruta retirada", confirm(R, m_d_old, lambda ch: old_resp, n1))
forged = lambda ch: (lambda b: b + NM.sk.sign(b))(pad16(b"KKUET-REVRESP-v1") + ch[16:] + b"\x00" + struct.pack(">H", 0) + digests(m_d_old)[1])
T(G, "G3-06", "M falsifica la respuesta", "D sin estado", "M firma la respuesta con su propia clave", "R21 respuesta invalida: ruta retirada", confirm(R, m_d_old, forged, n1))
R = mkR(); R.rx(r3.encode(m_d_old), NM.id, 0)
T(G, "G3-07", "B y M coludidos", "B firma respuestas declarando vigente la revision 0", "desafio normal", "confirmada", confirm(R, m_d_old, lambda ch: resp(NB, ch, CUR_B_OLD), n1),
  dem="RIESGO ABIERTO: si el firmante miente sobre su propia revision, el desafio no sirve.")
R = mkR(); R.rx(r3.encode(m_d_old), NM.id, 0); c0 = confirm(R, m_d_old, lambda ch: resp(NB, ch, CUR_B_OLD), n1); c1 = confirm(R, m_d_old, honest, n2)
T(G, "G3-08", "Cambio de coste entre comprobaciones", "confirmada en t=0 con revision 0 vigente; B pasa a revision 1 en t=10", "M sigue usando la revision 0; D vuelve a desafiar en t=30",
  "confirmada|R19 revision no vigente (vigente: 1): ruta retirada", c0 + "|" + c1,
  dem="RIESGO ABIERTO ACOTADO: entre t=10 y t=30 la ruta usa un coste obsoleto. La ventana es T_RECHECK, no cero.")
R = mkR(); a = R.rx(r3.encode(m_d_old), NM.id, 500)
T(G, "G3-09", "Receptor reiniciado", "D arranca sin tabla de aristas", "M presenta la revision 0", "aceptado, metrica=700|R19 revision no vigente (vigente: 1): ruta retirada", a + "|" + confirm(R, m_d_old, honest, n1))
unreachable = lambda ch: None
R = mkR(); R.rx(r3.encode(m_d_new), NM.id, 0); p1 = confirm(R, m_d_new, unreachable, n1); p2 = confirm(R, m_d_new, honest, n2)
T(G, "G3-10", "Particion y recuperacion", "B inalcanzable; despues vuelve", "desafio durante y despues de la particion", "R20 sin respuesta: ruta retirada|confirmada", p1 + "|" + p2)
L_MD2 = r3.quick_lsid(NM, ND, "MD-nueva"); R = mkR(); R.links[NM.id] = (L_MD2, 100)
T(G, "G3-11", "Reaparicion de un vecino", "M reinicia: nueva sesion de enlace con D", "M presenta un bloque firmado en la sesion anterior", "R12 Link_Session_ID", R.rx(r3.encode(m_d_new), NM.id, 0))
# resumen de estado por hash (gossip) frente a XOR y Bloom
def table_digest(edges): return H(pad16(b"KKUET-REVSUM-v1") + b"".join(k[0] + k[1] + struct.pack(">H", v[0]) + v[1] for k, v in sorted(edges.items())))
a_b1 = r3.append(NA, org, NB.id, L_AB, 1, 0, 500); b_e = r3.append(NB, a_b1, NE.id, L_BE, 0, 500, 100); e_d = r3.append(NE, b_e, ND.id, L_ED, 0, 100, 100)
R = mkR(); R.rx(r3.encode(m_d_old), NM.id, 0); W = mkR(); W.me = ND.id; W.rx(r3.encode(e_d), NE.id, 0)
dif = table_digest(R.st[NA.id]["edges"]) != table_digest(W.st[NA.id]["edges"])
g1 = R.rx(r3.encode(e_d), NE.id, 1)                                                 # ante resumen distinto se piden los anuncios firmados
b_m2_old = r3.append(NB, a_b0, NM.id, L_BM, 2, 200, 400); m_d2 = r3.append(NM, b_m2_old, ND.id, L_MD, 2, 400, 100)
T(G, "G3-12", "Resumen de aristas por hash entre vecinos", "D conoce A->B revision 0; su vecino E conoce la revision 1", "los resumenes difieren; D pide a E el anuncio firmado; M insiste con A->B revision 0",
  "resumenes distintos: True|aceptado, metrica=700|R16 bloque sustituido (rev 0 < 1) de A", "resumenes distintos: %s|%s|%s" % (dif, g1, R.rx(r3.encode(m_d2), NM.id, 2)),
  dem="El resumen solo avisa de que hay diferencia; lo que decide es el anuncio firmado que se pide despues.",
  nodem=NODEM[G] + " No ayuda con el bloque que un firmante dirige al atacante: ese bloque no llega por ningun otro vecino.")
rx_ = random.Random(256); honest_set = [H(b"arista honesta %d" % i) for i in range(20)]; target = 0
for d_ in honest_set: target ^= int.from_bytes(d_, "big")
cand = [int.from_bytes(H(b"bloque del atacante %d" % i), "big") for i in range(300)]
basis = {}                                                                          # eliminacion gaussiana sobre GF(2)
for i, v in enumerate(cand):
    m = 1 << i
    while v:
        hb = v.bit_length()
        if hb in basis: v ^= basis[hb][0]; m ^= basis[hb][1]
        else: basis[hb] = (v, m); break
v, m = target, 0
while v:
    hb = v.bit_length()
    if hb not in basis: break
    v ^= basis[hb][0]; m ^= basis[hb][1]
sub = [i for i in range(300) if (m >> i) & 1]; chk = 0
for i in sub: chk ^= cand[i]
T(G, "G3-13", "Resumen XOR manipulado", "resumen honesto = XOR de 20 resumenes de arista", "el atacante elige entre 300 bloques propios un subconjunto con el mismo XOR",
  "XOR igual al honesto con un conjunto totalmente distinto: True", "XOR igual al honesto con un conjunto totalmente distinto: %s" % (v == 0 and chk == target and len(sub) > 0),
  dem="Un resumen XOR no es resistente a colisiones: no puede usarse como compromiso de estado.", nodem="Tamano del subconjunto hallado: %d. No dice nada sobre resumenes con hash." % len(sub))
BM, BK = 2048, 4
def bpos(x): return [int.from_bytes(H(bytes([j]) + x)[:4], "big") % BM for j in range(BK)]
bloom = 0
for i in range(200):
    for p_ in bpos(b"rev %d" % i): bloom |= 1 << p_
fp = sum(all((bloom >> p_) & 1 for p_ in bpos(b"ausente %d" % i)) for i in range(20000)) / 20000
theo = (1 - math.exp(-BK * 200 / BM)) ** BK; ones = (1 << BM) - 1
T(G, "G3-14", "Filtro de Bloom manipulado", "filtro de 2048 bits, 4 hashes, 200 revisiones", "un nodo envia el filtro con todos los bits a 1",
  "falsos positivos medidos dentro de +-0,005 del teorico: True; el filtro saturado 'contiene' una revision inexistente: True",
  "falsos positivos medidos dentro de +-0,005 del teorico: %s; el filtro saturado 'contiene' una revision inexistente: %s" % (abs(fp - theo) < 0.005, all((ones >> p_) & 1 for p_ in bpos(b"inexistente"))),
  dem="Un filtro de Bloom no prueba presencia (falsos positivos, %.4f medido, %.4f teorico) y quien lo emite puede mentir." % (fp, theo), nodem="No evalua su utilidad como pista entre nodos honestos.")

# =====================================================================================================
# G5. Muestreo con revelacion diferida y contabilidad de trafico
# =====================================================================================================
G = "G5_sondas_contabilidad"
DEM[G] = "La verificacion del acuse de referencia acepta o rechaza asi; las perdidas son simuladas e independientes."
NODEM[G] = "No mide un enlace real ni el coste en hardware de un MAC adicional por trama. No modela rafagas."
k_tok, k_ack = HM(PRK, b"KKUET-LINK tok i2r\x01"), HM(PRK, b"KKUET-LINK ack i2r\x01")
WIN, RATE = 1024, 16
def tok(ctr, frame): return HM(k_tok, struct.pack(">Q", ctr) + frame)[:16]
def sampled(seed, first): return [c for c in range(first, first + WIN) if HM(seed, struct.pack(">Q", c))[0] < 256 // RATE]
def ack_tag(lsid, w, seed, bitmap, toks): return HM(k_ack, pad16(b"KKUET-SACK-v1") + lsid + struct.pack(">I", w) + seed + bitmap + b"".join(toks))[:16]
def bm_of(flags): return bytes(sum((1 << b) for b in range(8) if 8 * j + b < len(flags) and flags[8 * j + b]) for j in range((len(flags) + 7) // 8))
def window(seed_rng, loss, w=5, lsid=LSID2, mode="honesto", early=False):
    r = random.Random(seed_rng); first = w * WIN; frames = {c: r.randbytes(64) for c in range(first, first + WIN)}
    seed = r.randbytes(32); smp = sampled(seed, first)
    if early and mode == "preferente": got = {c for c in frames if c in smp or r.random() >= loss}      # conoce la muestra antes de tiempo
    else: got = {c for c in frames if r.random() >= loss}
    ring = {c: tok(c, frames[c]) for c in got}                                       # el receptor guarda el token de TODAS las tramas integras
    flags = [c in ring for c in smp]
    if mode == "miente": flags = [True] * len(smp)
    toks = [ring.get(c, b"\x00" * 16) for c, f in zip(smp, flags) if f]
    tag = ack_tag(lsid, w, seed, bm_of(flags), toks)
    return dict(frames=frames, seed=seed, smp=smp, flags=flags, tag=tag, real=1 - len(got) / WIN, w=w, lsid=lsid)
def verify_ack(x, w=None, lsid=None, flags=None, tag=None):
    flags = x["flags"] if flags is None else flags
    exp = ack_tag(x["lsid"] if lsid is None else lsid, x["w"] if w is None else w, x["seed"], bm_of(flags), [tok(c, x["frames"][c]) for c, f in zip(x["smp"], flags) if f])
    if not hmac.compare_digest(exp, x["tag"] if tag is None else tag): return "acuse invalido: ventana contada como perdida"
    return "valido, perdida muestreada %d/%d" % (flags.count(False), len(flags))
x0 = window(1, 0.0); x2 = window(2, 0.02)
RES[G] = dict(parametros=dict(ventana_tramas=WIN, tasa_muestreo="1/%d" % RATE, token_bytes=16, tag_bytes=16, anillo_receptor="65536 tokens x 16 B = 1 MiB por direccion",
    acuse_bytes_por_ventana=4 + 32 + len(bm_of(x0["flags"])) + 16),
    vector=dict(k_tok=hx(k_tok), k_ack=hx(k_ack), token_trama_5120=hx(tok(5120, x0["frames"][5120])), semilla_muestra=hx(x0["seed"]), n_muestreadas=len(x0["smp"]), tag_acuse=hx(x0["tag"])), pruebas=[])
T(G, "G5-01", "Acuse honesto sin perdidas", "ventana de 1024 tramas", "ninguno", "valido, perdida muestreada 0/%d" % len(x0["smp"]), verify_ack(x0))
T(G, "G5-02", "Acuse honesto con 2 % de perdidas", "ventana de 1024 tramas", "ninguno", "valido", verify_ack(x2)[:6], nodem=NODEM[G] + " Resultado: %s con perdida real %.4f; una sola ventana no estima bien el 2 %%." % (verify_ack(x2), x2["real"]))
xl = window(2, 0.02, mode="miente")
T(G, "G5-03", "Receptor que declara tramas muestreadas que no recibio", "2 % de perdidas", "bitmap con todo a 1 y tokens inventados", "acuse invalido: ventana contada como perdida", verify_ack(xl))
T(G, "G5-04", "Replay del acuse en otra ventana", "acuse valido de la ventana 5", "se presenta para la ventana 6", "acuse invalido: ventana contada como perdida", verify_ack(x0, w=6))
T(G, "G5-05", "Replay del acuse en otra sesion de enlace", "acuse valido", "se presenta bajo otro Link_Session_ID", "acuse invalido: ventana contada como perdida", verify_ack(x0, lsid=r3.S1["LSID"]))
fl = list(x2["flags"]); fl[fl.index(False)] = True
T(G, "G5-06", "Bitmap manipulado conservando el tag", "acuse honesto con perdidas", "se marca como recibida una trama perdida", "acuse invalido: ventana contada como perdida", verify_ack(x2, flags=fl))
def est(mode, early, n=40):
    lost = tot = 0; real = 0
    for i in range(n):
        x = window(1000 + i, 0.10, mode=mode, early=early); lost += x["flags"].count(False); tot += len(x["flags"]); real += x["real"]
    return lost / tot, real / n
e_ok, r_ok = est("honesto", False); e_pr, r_pr = est("preferente", True)
T(G, "G5-07", "Receptor que descarta el 10 % del trafico", "muestra revelada DESPUES de la ventana; 40 ventanas", "el receptor no sabe que tramas se auditaran",
  "perdida estimada dentro de +-0,02 de la real: True", "perdida estimada dentro de +-0,02 de la real: %s" % (abs(e_ok - r_ok) < 0.02),
  dem="Sin conocer la muestra, el receptor no puede favorecer las tramas auditadas (estimada %.4f, real %.4f)." % (e_ok, r_ok))
T(G, "G5-08", "Muestra revelada antes de tiempo", "error del emisor: la semilla se conoce durante la ventana", "el receptor protege solo las tramas muestreadas y descarta el 10 % del resto",
  "perdida estimada 0 con perdida real > 0,08: True", "perdida estimada 0 con perdida real > 0,08: %s" % (e_pr == 0 and r_pr > 0.08),
  dem="RIESGO: toda la garantia depende de que la semilla no se revele antes del fin de la ventana (estimada %.4f, real %.4f)." % (e_pr, r_pr))
dup = tok(5120, x0["frames"][5120]) == tok(5120, x0["frames"][5120]); dupc = tok(5121, x0["frames"][5120]) != tok(5120, x0["frames"][5120])
T(G, "G5-09", "Duplicados y contador", "trama 5120 integra", "la misma trama se presenta con otro contador", "token identico para el duplicado exacto: True; token distinto con otro contador: True",
  "token identico para el duplicado exacto: %s; token distinto con otro contador: %s" % (dup, dupc), nodem="El descarte de duplicados lo hace la ventana anti-replay del enlace, no probada aqui.")
# contabilidad
def ledger(rep, peer, lsid, interval, txf, txb, rxf, rxb):
    b = pad16(b"KKUET-LEDGER-v1") + rep.id + peer.id + lsid + struct.pack(">IQQQQ", interval, txf, txb, rxf, rxb); return b + rep.sk.sign(b)
def led(l): return struct.unpack(">IQQQQ", l[96:132])
def pair_check(lx, ly, tol):
    if not (r3.ed_ok(r3.KEYS[lx[16:48]], lx[:-64], lx[-64:]) and r3.ed_ok(r3.KEYS[ly[16:48]], ly[:-64], ly[-64:])): return "firma invalida"
    tx, rx = led(lx)[1], led(ly)[3]
    if rx > tx: return "imposible: el receptor declara mas tramas de las enviadas"
    if tx - rx > tol: return "discrepancia en el enlace: no se puede determinar que extremo miente ni si es perdida fisica"
    return "coherente"
lx = ledger(NA, NB, L_AB, 7, 100000, 6400000, 0, 0)
T(G, "G5-10", "Libros coherentes", "A envio 100000 tramas a B", "B declara 99990 recibidas, tolerancia 50", "coherente", pair_check(lx, ledger(NB, NA, L_AB, 7, 0, 0, 99990, 6399360), 50))
T(G, "G5-11", "Receptor que declara de mas", "A envio 100000", "B declara 100500", "imposible: el receptor declara mas tramas de las enviadas", pair_check(lx, ledger(NB, NA, L_AB, 7, 0, 0, 100500, 0), 50))
T(G, "G5-12", "Discrepancia entre libros", "A envio 100000", "B declara 90000", "discrepancia en el enlace: no se puede determinar que extremo miente ni si es perdida fisica", pair_check(lx, ledger(NB, NA, L_AB, 7, 0, 0, 90000, 0), 50),
  dem="La contabilidad localiza un enlace (un par de nodos), no un culpable.")
def conserv(rx_in, tx_out, local, dropped): return "coherente" if rx_in == tx_out + local + dropped else "descuadre interno de %d tramas" % (rx_in - tx_out - local - dropped)
T(G, "G5-13", "Perdida dentro de un nodo declarada como congestion", "B recibe 100000, reenvia 90000, declara 10000 descartes por congestion", "todos los libros cuadran", "coherente", conserv(100000, 90000, 0, 10000),
  dem="RIESGO ABIERTO: un descarte malicioso declarado como congestion es indistinguible en la contabilidad.")
T(G, "G5-14", "Nodo que no declara lo que descarta", "B recibe 100000, reenvia 90000, declara 0 descartes", "auditoria de conservacion con los libros de sus vecinos", "descuadre interno de 10000 tramas", conserv(100000, 90000, 0, 0),
  nodem="Requiere que un tercero reuna los libros firmados de todos los enlaces de B; ese mecanismo de recogida no esta especificado.")

# =====================================================================================================
# G6. Identificadores de sesion de 64 bits
# =====================================================================================================
G = "G6_identificadores"
DEM[G] = "El asignador de referencia cumple la propiedad por construccion ante ese generador adversario."
NODEM[G] = "No prueba la implementacion de la tabla en hardware ni su comportamiento con concurrencia."
Q_EXPIRE, MAX_TRIES = 120, 8
class SidAlloc:
    def __init__(s, boot, rnd): s.pre = struct.pack(">H", boot & 0xFFFF); s.rnd = rnd; s.active = set(); s.quar = {}
    def alloc(s, now):
        s.quar = {k: t for k, t in s.quar.items() if now - t < Q_EXPIRE}
        for _ in range(MAX_TRIES):
            v = s.pre + s.rnd(6)
            if v[2:] != b"\x00" * 6 and v not in s.active and v not in s.quar: s.active.add(v); return v
        raise RuntimeError("ID_ALLOC_FAIL")
    def close(s, v, now): s.active.discard(v); s.quar[v] = now
def seal64(key, sid, ctr, pt):
    hdr = sid + struct.pack(">Q", ctr); return hdr + ChaCha20Poly1305(key).encrypt(b"\x00" * 4 + struct.pack("<Q", ctr), pt, hdr)
def open64(key, dg):
    try: ChaCha20Poly1305(key).decrypt(b"\x00" * 4 + struct.pack("<Q", struct.unpack(">Q", dg[8:16])[0]), dg[16:], dg[:16]); return "ACEPTADO"
    except InvalidTag: return "rechazado: tag"
K_I2R = bytes.fromhex("c1cbb8402738c6866b9d0c89129a00c7fc69e9bd24e8425cc858e2bd04998cb1")
def cyc(vals):
    it = [0]
    def f(n): v = vals[it[0] % len(vals)]; it[0] += 1; return v
    return f
al = SidAlloc(41, random.Random(64).randbytes); sid = al.alloc(0); dg = seal64(K_I2R, sid, 0, b"KKUET datagram 0")
def coll(n, bits): return -math.expm1(-n * (n - 1) / 2 / 2.0 ** bits)
RES[G] = dict(formato="Receiver_Session_ID (8) = BE16(Boot_Counter mod 65536) || 48 bits del DRBG; AAD = cabecera de 16 bytes",
    vector=dict(session_id=hx(sid), datagrama_ctr0=hx(dg)),
    colision_sin_comprobar_48_bits=[dict(sesiones=n, prob=coll(n, 48)) for n in (1000, 100000, 1000000)],
    choque_con_sesion_obsoleta_de_un_par={"32 bits, 100000 obsoletas": 100000 / 2.0 ** 32, "64 bits con prefijo de arranque": 0.0}, pruebas=[])
T(G, "G6-01", "Datagrama con cabecera de 16 bytes", "clave k_i2r de la ronda 1", "ninguno", "ACEPTADO", open64(K_I2R, dg))
bd = bytearray(dg); bd[7] ^= 1
T(G, "G6-02", "Session_ID alterado", "datagrama valido", "un bit del identificador cambiado", "rechazado: tag", open64(K_I2R, bytes(bd)))
al = SidAlloc(41, cyc([b"\xaa" * 6])); first = al.alloc(0)
try: second = hx(al.alloc(0))
except RuntimeError as e: second = str(e)
T(G, "G6-03", "Generador que repite siempre el mismo valor", "una sesion ya activa con ese identificador", "se pide otro identificador", "ID_ALLOC_FAIL", second,
  dem="El asignador nunca entrega un duplicado activo: ante un generador roto falla cerrado tras 8 intentos.")
al = SidAlloc(41, cyc([b"\x01" * 6, b"\x02" * 6, b"\x03" * 6])); ids = [al.alloc(0) for _ in range(3)]
try: al.alloc(0); r4 = "asignado"
except RuntimeError as e: r4 = str(e)
T(G, "G6-04", "Generador con ciclo de 3 valores", "3 sesiones activas", "cuarta peticion", "3 distintos: True|ID_ALLOC_FAIL", "3 distintos: %s|%s" % (len(set(ids)) == 3, r4))
a41, a42 = SidAlloc(41, random.Random(9).randbytes), SidAlloc(42, random.Random(9).randbytes)
s41, s42 = [a41.alloc(0) for _ in range(1000)], [a42.alloc(0) for _ in range(1000)]
T(G, "G6-05", "Mismo flujo aleatorio en dos arranques", "arranques 41 y 42 con generador identico", "1000 asignaciones en cada uno", "identificadores comunes: 0", "identificadores comunes: %d" % len(set(s41) & set(s42)),
  dem="El prefijo de arranque impide por construccion reutilizar identificadores entre arranques consecutivos.", nodem="El prefijo se repite cada 65536 arranques.")
al = SidAlloc(41, cyc([b"\x07" * 6, b"\x07" * 6, b"\x08" * 6, b"\x07" * 6])); v = al.alloc(0); al.close(v, 10); v2 = al.alloc(20); v3 = al.alloc(10 + Q_EXPIRE)
T(G, "G6-06", "Cuarentena y expiracion", "identificador cerrado en t=10", "el generador lo vuelve a proponer en t=20 y en t=130", "en t=20 se evita: True; en t=130 se reutiliza: True",
  "en t=20 se evita: %s; en t=130 se reutiliza: %s" % (v2 != v, v3 == v))
T(G, "G6-07", "Datagrama antiguo hacia un identificador reutilizado", "identificador reasignado a una sesion con otra clave", "llega un datagrama de la sesion anterior", "rechazado: tag",
  open64(H(b"clave de la sesion nueva"), seal64(K_I2R, v, 3, b"antiguo")))
T(G, "G6-08", "Limite del prefijo de arranque", "arranques 41 y 65577 (41 + 65536)", "mismo flujo aleatorio", "prefijos iguales: True", "prefijos iguales: %s" % (SidAlloc(41, None).pre == SidAlloc(65577, None).pre),
  dem="LIMITE DECLARADO: tras 65536 arranques el prefijo se repite; la unicidad vuelve a depender de la aleatoriedad.")

# =====================================================================================================
# G8. Revision criptografica: comprobaciones ejecutables
# =====================================================================================================
G = "G8_revision"
DEM[G] = "La comprobacion se cumple en el codigo de referencia."
NODEM[G] = "No sustituye a una revision por terceros ni a un analisis formal."
LABELS = [b"KKUET-DRBG-v1", b"KKUET-SEEDFP-v1", b"KKUET-STCH-v1", b"KKUET-CKPT-v1", b"KKUET-LSID-v2", b"KKUET-REVCHAL-v1", b"KKUET-REVRESP-v1", b"KKUET-REVSUM-v1",
          b"KKUET-SACK-v1", b"KKUET-LEDGER-v1", b"KKUET-ROUTE-v3", b"KKUET-RBH-v3", b"KKUET-LSID-v1", b"KKUET-LINK-TH-v1", b"KKUET-LINK-AU-I", b"KKUET-LINK-AU-R"]
pl = [pad16(l) for l in LABELS]
RES[G] = dict(etiquetas=[l.decode() for l in LABELS], pruebas=[])
T(G, "G8-01", "Separacion de dominios", "16 etiquetas de firma, hash y MAC", "ninguno", "todas caben en 16 bytes: True; todas distintas: True; ninguna es prefijo de otra tras el relleno: True",
  "todas caben en 16 bytes: %s; todas distintas: %s; ninguna es prefijo de otra tras el relleno: %s" % (all(len(l) <= 16 for l in LABELS), len(set(pl)) == len(pl), len(set(pl)) == len(pl)))
RC = r3.Receiver(NC.id); RC.links = {NB.id: (r3.L_BC, 401)}; wire = r3.encode(r3.b_c0)
w1 = wire[:42] + b"\x01" + wire[43:]; w2 = wire[:42] + b"\x01\x00" + wire[44:44 + r3.BL]; w3 = wire[:43] + b"\x01" + wire[44:]
T(G, "G8-02", "Block_Count no esta firmado", "anuncio valido de 2 bloques", "se cambia Block_Count a 1 sin recortar; y recortando", "R1 longitud/cabecera|R10 Next final != yo", RC.rx(w1, NB.id, 0) + "|" + RC.rx(w2, NB.id, 0),
  dem="Aunque Block_Count no entra en la firma, alterarlo no produce un anuncio aceptable.")
T(G, "G8-03", "Flags no esta firmado", "anuncio valido", "Flags = 1", "R1 longitud/cabecera", RC.rx(w3, NB.id, 0), dem="Mientras Flags deba ser 0 no hay riesgo; cualquier uso futuro obliga a firmarlo.")
T(G, "G8-04", "Longitudes de estructuras", "estructuras de esta ronda", "ninguno", "checkpoint 92, desafio 170, respuesta 269, libro 196, cabecera E2E 16",
  "checkpoint %d, desafio %d, respuesta %d, libro %d, cabecera E2E %d" % (len(ck_body(NA.id, sw.hist[0])), len(chal(NA.id, E0, Q0, NB.id, NM.id, ND.id, n1)), len(honest(chal(NA.id, E0, Q0, NB.id, NM.id, ND.id, n1))), len(lx), 16))

tot = sum(len(v["pruebas"]) for v in RES.values()); okc = sum(p["coincide"] for v in RES.values() for p in v["pruebas"])
RES["resumen"] = dict(pruebas=tot, coinciden_con_lo_esperado=okc, por_grupo={k: "%d/%d" % (sum(p["coincide"] for p in v["pruebas"]), len(v["pruebas"])) for k, v in RES.items() if "pruebas" in v},
    aviso="'Coincide' significa que el resultado es el que la especificacion predice, incluidos los casos en que predice que el ataque FUNCIONA (riesgos abiertos).")
json.dump(RES, sys.stdout, indent=1, ensure_ascii=False)
