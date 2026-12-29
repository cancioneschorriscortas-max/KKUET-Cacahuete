#!/usr/bin/env python3
"""KKUET R6.1 - correcciones de la revision del arquitecto sobre R6. No anade funciones salvo las pedidas.

Requiere kkuet_vectors_r2.py .. kkuet_vectors_r6.py en el mismo directorio y, para el grupo G, gopeer/kkuetpeer
(fuentes gopeer/main.go y gopeer/strict.go). Uso: python3 kkuet_vectors_r61.py > kkuet_vectors_r61.json   (~1-2 min)

AVISO: relojes, TPM y flash simulados. Claves publicas de prueba. Nada de esto es una prueba de hardware.
"""
import contextlib, hashlib, hmac, io, json, os, random, struct, subprocess, sys, tempfile, warnings
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.environ.get("KKUET_GO_PEER", os.path.join(HERE, "gopeer", "kkuetpeer"))
os.environ["KKUET_GO_PEER"] = "/no-ejecutar-el-grupo-X-de-r6-al-importar"
with contextlib.redirect_stdout(io.StringIO()), warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import kkuet_vectors_r6 as r6
r2, r3, r4, r5 = r6.r2, r6.r3, r6.r4, r6.r5
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

H, HM, pad16, hx = r3.H, r3.HM, r3.pad16, r3.hx
NA, NB, NC, ND, NE, NM = r3.NA, r3.NB, r3.NC, r3.ND, r3.NE, r3.NM
NAMES, strict_ok = r6.NAMES, r5.strict_ok
ROOT, INTER, ROGUE, NB_, NA_, NOW = r5.ROOT, r5.INTER, r5.ROGUE, r5.NB_, r5.NA_, r5.NOW
CERT, c_int, c_root, CH, SER, FAR, S_INT1, S_ROOT1, srl, REAL = r6.CERT, r6.c_int, r6.c_root, r6.CH, r6.SER, r6.FAR, r6.S_INT1, r6.S_ROOT1, r6.srl, r6.REAL
RES = {}; DEM = {}; NODEM = {}
def T(g, tid, objetivo, estado, ataque, esperado, obtenido, dem=None, nodem=None):
    RES.setdefault(g, {"pruebas": []})["pruebas"].append(dict(id=tid, objetivo=objetivo, estado_inicial=estado, mensaje_o_ataque=ataque,
        resultado_esperado=esperado, resultado_obtenido=obtenido, coincide=(esperado == obtenido), demuestra=dem or DEM[g], no_demuestra=nodem or NODEM[g]))

# ============================================================ reloj, almacen y validacion R6.1
SKEW, T_SYNC_MAX, T_HOLD_MAX, T_BOOT, FLOOR_MARGIN, SRL_GRACE, T_SESSION_MAX, T_REVALIDATE, FLOOR_STEP, MAX_NEIGH = 300, 86400, 259200, 600, 300, 86400, 86400, 300, 3600, 24
class Clock:
    def __init__(s, rtc, floor=0, mode="UNSYNCED"):
        s.rtc = rtc; s.floor = floor; s.mode = mode; s.est = rtc if mode != "UNSYNCED" else None; s.t0 = s.est; s.srl_time = 0; s.up = 0
    def now(s): return max(s.rtc if s.mode == "UNSYNCED" else s.est, s.floor, s.srl_time)
    def advance(s, dt):
        s.rtc += dt; s.up += dt
        if s.mode != "UNSYNCED":
            s.est += dt; age = s.est - s.t0
            if s.mode == "SYNCED" and age > T_SYNC_MAX: s.mode = "HOLDOVER"
            if s.mode == "HOLDOVER" and age > T_HOLD_MAX: s.mode = "EXPIRED"
    def on_quorum(s, pairs, f=1):
        vals = sorted(dict(pairs).values())
        if len(vals) < 2 * f + 1: return "insuficiente"
        v = vals[f]; s.est = max(v, s.floor); s.t0 = s.est; s.mode = "SYNCED"; s.floor = max(s.floor, v - FLOOR_MARGIN); return "SYNCED"
    def check(s, nb, na):
        if max(s.floor, s.srl_time) > na: return "C17 caducado (cota inferior)"
        k = 0 if s.mode == "UNSYNCED" else SKEW
        if s.now() - k > na: return "C17 caducado"
        if s.now() + k < nb: return "C16 aun no valido"
        return None
    def restricted(s): return s.mode == "EXPIRED" or (s.mode == "UNSYNCED" and s.up > T_BOOT)
class Store:
    def __init__(s, clock, anchor=None): s.c = clock; s.d = {}; s.anchor = anchor; s.warn = []
    def _time(s): s.c.srl_time = max([p["issued"] for p in s.d.values()], default=0)
    def accept(s, raw):
        p = r6.srl_parse(raw)
        if isinstance(p, str): return p
        if s.c.mode != "UNSYNCED" and p["issued"] > s.c.now() + SKEW: return "S07 emitida en el futuro"
        old = s.d.get(p["issuer"])
        if old:
            if p["number"] < old["number"]: return "S05 numero no creciente"
            if p["number"] == old["number"]: return "OK (ya la tenia)" if p["raw"] == old["raw"] else "S06 EQUIVOCACION de la CA"
        s.d[p["issuer"]] = p; s._time()
        if s.anchor: s.anchor.write(s.c.now(), critical=True)
        return "OK"
    def state(s, issuer):
        p = s.d.get(issuer)
        if p is None: return "sin lista"
        n = s.c.now(); return "FRESH" if n <= p["nxt"] else ("GRACE" if n <= p["nxt"] + SRL_GRACE else "EXPIRED")
    def index(s): return {k: (p["number"], H(p["raw"])) for k, p in s.d.items()}
def parse(c):
    d = r5.parse(c)
    if isinstance(d, str): return d
    if 1 in d["ext"]:
        v = d["ext"][1]; ids = [v[i:i + 32] for i in range(0, len(v), 32)]
        if len(ids) > MAX_NEIGH: return "C14 Allowed_Neighbors mal formada"
        if any(ids[i] <= ids[i - 1] for i in range(1, len(ids))): return "C14 Allowed_Neighbors no canonica"
    return d
def validate(leaf, chain, clock, store, roots=r6.ROOTS):
    d = parse(leaf)
    if isinstance(d, str): return d
    if d["type"] != 3: return "C15 tipo inesperado"
    depth = 0
    while True:
        e = clock.check(d["nb"], d["na"])
        if e: return e
        if d["type"] == 1:
            if d["issuer"] != d["subject"] or d["subject"] not in roots: return "C18 raiz no confiable"
            return "OK" if strict_ok(d["pk"], pad16(b"KKUET-CERT-v1") + d["tbs"], d["sig"]) else "C19 firma"
        pi = next((p for p in (parse(c) for c in chain) if not isinstance(p, str) and p["subject"] == d["issuer"]), None)
        if pi is None: return "C20 emisor no encontrado"
        if pi["type"] == 3: return "C21 el emisor no es una CA"
        if not strict_ok(pi["pk"], pad16(b"KKUET-CERT-v1") + d["tbs"], d["sig"]): return "C19 firma"
        st = store.state(d["issuer"])
        if st in ("sin lista", "EXPIRED"): return "C24 sin lista de revocacion vigente del emisor (%s)" % st
        if st == "GRACE": store.warn.append("lista en GRACE")
        if d["serial"] in store.d[d["issuer"]]["serials"]: return "C23 revocado" if depth == 0 else "C23 emisor revocado"
        depth += 1
        if depth > 2: return "C22 cadena demasiado larga"
        d = pi
def mkstore(clock, extra=(), anchor=None, base=(S_ROOT1, S_INT1)):
    st = Store(clock, anchor); [st.accept(x) for x in list(base) + list(extra)]; return st
def neigh(c): d = parse(c); return None if isinstance(d, str) or 1 not in d["ext"] else {d["ext"][1][i:i + 32] for i in range(0, len(d["ext"][1]), 32)}
def l07(mine, theirs):
    a, b = neigh(mine), neigh(theirs)
    if a is None or b is None: return "L07 certificado sin lista de vecinos"
    return "OK" if (parse(theirs)["subject"] in a and parse(mine)["subject"] in b) else "L07 vecino no autorizado"

# ============================================================ P: persistencia de la cota, epoca y listas; holdover
G = "P_persistencia_y_reloj"
DEM[G] = "La logica de referencia da ese veredicto con TPM, flash y reloj simulados."
NODEM[G] = "No hay TPM ni flash reales; 'atomico' es una regla escrita, no ejercitada."
K_STATE = H(b"clave de estado sellada (marcador de prueba)")
def st3_pack(boot, widx, anchor, prev, floor, own_epoch, targets, srls):
    b = (b"KKS3" + struct.pack(">III", boot, widx, anchor) + prev + struct.pack(">QQI", floor, own_epoch, len(targets)) + b"".join(t + struct.pack(">Q", e) for t, e in sorted(targets.items()))
         + struct.pack(">I", len(srls)) + b"".join(k + struct.pack(">Q", n) + h for k, (n, h) in sorted(srls.items())))
    return b + HM(K_STATE, b)
def st3_load(blob, tpm_boot, tpm_anchor):
    if blob is None or len(blob) < 100 or blob[:4] != b"KKS3" or not hmac.compare_digest(HM(K_STATE, blob[:-32]), blob[-32:]): return "FRIO: fichero ausente o MAC invalido"
    boot, widx, anchor = struct.unpack(">III", blob[4:16])
    if boot != tpm_boot: return "FRIO: fichero de otro arranque"
    if anchor != tpm_anchor: return "ROLLBACK DETECTADO: ancla TPM"
    floor, own, nt = struct.unpack(">QQI", blob[48:68]); p = 68 + 40 * nt; ns = struct.unpack(">I", blob[p:p + 4])[0]
    return dict(floor=floor, own_epoch=own, targets={blob[68 + 40 * i:100 + 40 * i]: struct.unpack(">Q", blob[100 + 40 * i:108 + 40 * i])[0] for i in range(nt)},
                srls={blob[p + 4 + 72 * i:p + 36 + 72 * i]: (struct.unpack(">Q", blob[p + 36 + 72 * i:p + 44 + 72 * i])[0], blob[p + 44 + 72 * i:p + 76 + 72 * i]) for i in range(ns)})
class Disk:                                              # flash simulada: fichero de estado + listas completas (sin proteger por si mismas)
    def __init__(s): s.state = None; s.srl = {}; s.hist = []
class Dev:
    def __init__(s, rtc, disk=None, tpm_anchor=0):
        s.disk = disk or Disk(); s.anchor = r5.Anchor(); s.tpm_anchor = tpm_anchor; s.clock = Clock(rtc); s.store = Store(s.clock); s.widx = 0; s.saved_floor = 0; s.alarm = []
    def save(s, critical=False):
        if critical: s.tpm_anchor += 1
        s.widx += 1; blob = st3_pack(41, s.widx, s.tpm_anchor, b"\x00" * 32, s.clock.floor, 41 << 32, {}, s.store.index())
        s.disk.state = blob; s.disk.hist.append(blob); s.disk.srl = {k: p["raw"] for k, p in s.store.d.items()}; s.saved_floor = s.clock.floor
    def accept_srl(s, raw):
        r = s.store.accept(raw)
        if r == "OK": s.save(critical=True)
        return r
    def quorum(s, pairs):
        r = s.clock.on_quorum(pairs)
        if s.clock.floor - s.saved_floor >= FLOOR_STEP: s.save()
        return r
    def boot(s, rtc):
        v = st3_load(s.disk.state, 41, s.tpm_anchor)
        n = Dev(rtc, s.disk, s.tpm_anchor)
        if isinstance(v, str): n.alarm.append(v); return n, v
        n.clock.floor = v["floor"]; n.saved_floor = v["floor"]
        for k, (num, h) in v["srls"].items():
            raw = s.disk.srl.get(k)
            if raw is None or H(raw) != h or r6.srl_parse(raw)["number"] != num: n.alarm.append("lista en disco no coincide con el estado"); continue
            n.store.accept(raw)
        return n, "cargado"
WP = [(w, REAL) for w in r6.WIDS[:3]]; c_exp = CERT[NB.id]
S_LATE = srl(INTER, 2, REAL - 50, REAL + 30 * 86400, []); S_ROOT_L = srl(ROOT, 2, REAL - 50, REAL + 30 * 86400, [])
RES[G] = dict(parametros=dict(T_HOLDOVER_MAX_s=T_HOLD_MAX, T_BOOT_SYNC_s=T_BOOT, FLOOR_STEP_s=FLOOR_STEP, T_SESSION_MAX_s=T_SESSION_MAX, T_REVALIDATE_s=T_REVALIDATE),
    formato_estado_KKS3="'KKS3' || Boot(4) || Write_Index(4) || Anchor(4) || Prev_Chain_Hash(32) || Time_Floor(8) || Own_Epoch(8) || NT(4) || NT x [Target(32) || Epoca(8)] || NS(4) || NS x [Issuer_Key_ID(32) || SRL_Number(8) || SHA-256(lista)(32)] || HMAC-SHA256(32)", pruebas=[])
c0 = r6.Clock(NOW); c0.on_quorum(WP); f_before = c0.floor; c1 = r6.Clock(NOW)
T(G, "P-01", "Reproducir: la cota por quorum se pierde al reiniciar", "codigo R6; cota subida por quorum", "reinicio con el reloj local atrasado", "cota antes > 0: True; cota tras reiniciar: 0; el caducado se acepta: OK",
  "cota antes > 0: %s; cota tras reiniciar: %d; el caducado se acepta: %s" % (f_before > 0, c1.floor, r6.validate6(c_exp, CH, c1, r6.mkstore(c1))), dem="PROBLEMA REPRODUCIDO en el codigo de la ronda 6.")
d = Dev(NOW); d.accept_srl(S_ROOT1); d.accept_srl(S_INT1); d.quorum(WP); d.accept_srl(S_ROOT_L); d.accept_srl(S_LATE); n, v = d.boot(NOW)
T(G, "P-02", "La cota y las listas sobreviven al reinicio", "cota por quorum y listas persistidas en KKS3", "reinicio con el reloj local atrasado y sin testigos", "cargado|C17 caducado (cota inferior)|numero de lista de la intermedia: 2",
  "%s|%s|numero de lista de la intermedia: %d" % (v, validate(c_exp, CH, n.clock, n.store), n.store.d[INTER.kid]["number"]))
d.disk.srl[INTER.kid] = S_INT1; n, v = d.boot(NOW)
T(G, "P-03", "Lista en disco sustituida por una anterior", "el estado registra numero 2 y su hash", "el atacante cambia el fichero de la lista por la numero 1, que tiene firma valida",
  "cargado|alarma: lista en disco no coincide con el estado|C24 sin lista de revocacion vigente del emisor (sin lista)", "%s|alarma: %s|%s" % (v, n.alarm[0], validate(r6.mkcert(NA, na=NA_ + 5 * 31536000, serial=2601), CH, n.clock, n.store)))
d = Dev(NOW); d.accept_srl(S_ROOT1); d.accept_srl(S_INT1); old = d.disk.state; d.accept_srl(r6.S_REV_B); d.disk.state = old
T(G, "P-04", "Rollback del fichero de estado a antes de una revocacion", "aceptar una lista es cambio critico: ancla TPM", "se restaura el fichero anterior a la lista que revoca a B", "ROLLBACK DETECTADO: ancla TPM", d.boot(NOW)[1],
  nodem=NODEM[G] + " En esta prueba cada cambio critico ancla de inmediato; con el intervalo minimo de 10 min de la ronda 5 quedaria pendiente hasta 600 s.")
d = Dev(NOW); d.quorum([(w, NOW + 1000) for w in r6.WIDS[:3]]); w1 = d.widx; d.quorum([(w, NOW + 9000) for w in r6.WIDS[:3]])
T(G, "P-05", "Cuando se escribe la cota", "cota persistida 0", "quorum que sube la cota 700 s; quorum que la sube 8700 s", "escrituras tras el primero: 1; tras el segundo: 2", "escrituras tras el primero: %d; tras el segundo: %d" % (w1, d.widx),
  dem="La cota se escribe cuando supera en 3600 s a la guardada. VENTANA DECLARADA: tras un reinicio puede perderse hasta 1 h de cota.", nodem=NODEM[G] + " El primer quorum sube la cota mas de 3600 s desde 0, por eso escribe.")
S_FUT = srl(INTER, 2, NOW + 5 * 31536000, NOW + 6 * 31536000, []); c6 = r6.Clock(NOW); s6 = r6.mkstore(c6); a6 = s6.accept(S_FUT)
T(G, "P-06", "Reproducir: lista fechada en el futuro con el nodo sin sincronizar", "codigo R6; nodo UNSYNCED", "lista firmada por la CA con fecha 5 anos por delante", "OK; la cota permanente sube 5 anos: True; certificado valido: C17 caducado (cota inferior)",
  "%s; la cota permanente sube 5 anos: %s; certificado valido: %s" % (a6, c6.floor == NOW + 5 * 31536000, r6.validate6(CERT[NA.id], CH, c6, s6)), dem="PROBLEMA REPRODUCIDO: la cota de R6 no baja nunca; el dano era permanente.")
ck = Clock(NOW); st = mkstore(ck); a = st.accept(S_FUT); v1 = validate(CERT[NA.id], CH, ck, st); fl = ck.floor
a2 = st.accept(srl(INTER, 3, NOW, FAR, [])); v2 = validate(CERT[NA.id], CH, ck, st)
T(G, "P-07", "La misma lista con las reglas R6.1", "nodo UNSYNCED", "llega la lista futura; despues la CA emite la numero 3 con fecha correcta", "OK|C17 caducado (cota inferior)|cota permanente intacta: True|OK|OK",
  "%s|%s|cota permanente intacta: %s|%s|%s" % (a, v1, fl == 0, a2, v2), dem="La fecha de las listas es una cota aparte que sigue a la lista vigente: un error de la CA lo corrige la propia CA. Sigue siendo denegacion mientras dura.")
ck = Clock(NOW, mode="SYNCED"); m = []
for dt in (T_SYNC_MAX, 1, T_HOLD_MAX - T_SYNC_MAX - 1, 1): ck.advance(dt); m.append(ck.mode + ("/restringido" if ck.restricted() else ""))
r_ = ck.on_quorum([(w, ck.now()) for w in r6.WIDS[:3]])
T(G, "P-08", "Limite de HOLDOVER", "SYNCED", "24 h; +1 s; hasta 72 h; +1 s; nuevo quorum", "SYNCED|HOLDOVER|HOLDOVER|EXPIRED/restringido|SYNCED; restringido: False", "|".join(m) + "|%s; restringido: %s" % (r_, ck.restricted()))
ck = Clock(NOW); ck.advance(T_BOOT); b1 = ck.restricted(); ck.advance(1)
T(G, "P-09", "Ventana de arranque sin hora autenticada", "UNSYNCED recien arrancado", "pasan 600 s; un segundo mas", "restringido a los 600 s: False; a los 601 s: True", "restringido a los 600 s: %s; a los 601 s: %s" % (b1, ck.restricted()),
  dem="Sesion restringida = solo mensajes de hora, listas y certificados; ni datos ni rutas. Evita el bloqueo circular: se puede hablar para sincronizarse.")

# ============================================================ S: estados de la lista y vida de la sesion
G = "S_estados_srl"
DEM[G] = DEM["P_persistencia_y_reloj"]; NODEM[G] = "No hay temporizador real: el paso del tiempo lo dicta el guion."
ck = Clock(NOW); st = mkstore(ck, base=(S_ROOT1, srl(INTER, 1, NOW - 1000, NOW + 100, []))); seq = []
for dt in (100, 1, SRL_GRACE - 1, 1):
    ck.advance(dt); seq.append("%s:%s" % (st.state(INTER.kid), validate(CERT[NA.id], CH, ck, st)))
RES[G] = dict(estados={"FRESH": "hora <= Next_Update: aceptar", "GRACE": "hasta Next_Update + 24 h: aceptar, registrar aviso y pedir lista nueva", "EXPIRED": "despues: C24; no hay handshakes nuevos y las sesiones activas se cierran en la siguiente revalidacion"}, pruebas=[])
T(G, "S1-01", "Transiciones FRESH, GRACE, EXPIRED", "lista con Next_Update = t0 + 100", "t0+100; +1 s; fin de la gracia; +1 s", "FRESH:OK|GRACE:OK|GRACE:OK|EXPIRED:C24 sin lista de revocacion vigente del emisor (EXPIRED); avisos: 2",
  "|".join(seq) + "; avisos: %d" % len(st.warn))
# Peer R6.1
def pre(t, body): return bytes([t]) + struct.pack(">H", len(body)) + body
unpre = r6.unpre
class Peer(r6.Peer):
    def __init__(s, node, clock, store, port, boot, rnd, cert=None, local_cost=250):
        super().__init__(node, clock, store, port, boot, rnd, cert=cert, local_cost=local_cost); s.dh_ops = 0; s.closed = None; s.cache = {}
    def on_hello(s, rec):
        b = unpre(rec, 2 if s.role == "I" else 1)
        if b is None or len(b) != 128: return "L04 registro K-HELLO"
        if b[1] != 4: return "L04 version"
        if b[124:128] != b"\x00" * 4: return "L04 campo reservado"
        if (s.role == "I") != (s.node.id < b[4:36]): return "L04 rol incorrecto para los Switch_ID"
        if b[4:36] not in (neigh(s.chain[0]) or set()): return "L00 Switch_ID fuera de mi lista de vecinos"
        s.dh_ops += 1
        return super().on_hello(rec)
    def on_certs(s, rec):
        b = unpre(rec, 3)
        if not b: return "L01 registro de certificados"
        pc = []; p = 1
        for _ in range(b[0]):
            if p + 2 > len(b) or p + 2 + struct.unpack(">H", b[p:p + 2])[0] > len(b): return "L01 registro de certificados"
            l = struct.unpack(">H", b[p:p + 2])[0]; pc.append(b[p + 2:p + 2 + l]); p += 2 + l
        if not pc or p != len(b): return "L01 registro de certificados"
        v = validate(pc[0], pc[1:] + s.chain[1:], s.clock, s.store)
        if v != "OK": return "certificado: " + v
        if r5.cert_hash(pc[0]) != s.ph[92:124]: return "L02 Cert_Hash"
        s.peer = parse(pc[0]); s.peer_chain = pc
        if s.peer["subject"] != s.ph[4:36]: return "L03 Switch_ID"
        return l07(s.chain[0], pc[0])
    def on_confirm(s, rec):
        v = super().on_confirm(rec)
        if v == "OK": s.t_start = s.clock.now(); s.cache = {r5.cert_hash(s.chain[0]): s.chain[0], r5.cert_hash(s.peer_chain[0]): s.peer_chain[0]}
        return v
    def rekey(s):
        if s.txp >= 254: return "fase maxima: requiere handshake completo"
        super().rekey(); return "OK"
    def recv(s, f, now=0):
        r, ft, pt = super().recv(f, now)
        if r == "OK" and s.clock.restricted() and (ft == 0x10 or (pt and pt[0] == 0x40)):
            s.errors["M03 sesion restringida"] = s.errors.get("M03 sesion restringida", 0) + 1; return "M03 sesion restringida", ft, None
        return r, ft, pt
    def tick(s, dt):
        s.clock.advance(dt)
        v = validate(s.peer_chain[0], s.peer_chain[1:] + s.chain[1:], s.clock, s.store)
        if v != "OK": s.closed = "sesion cerrada: " + v
        elif s.clock.now() - s.t_start > T_SESSION_MAX: s.closed = "sesion cerrada: vida maxima de sesion"
        return s.closed or "sesion mantenida"
def mkpeer(node, seed, port=1, boot=41, cert=None, extra=(), rtc=NOW, base=(S_ROOT1, S_INT1), mode="UNSYNCED"):
    ck = Clock(rtc, mode=mode); return Peer(node, ck, mkstore(ck, extra, base=base), port, boot, random.Random(seed).randbytes, cert=cert)
handshake = r6.handshake
short = (S_ROOT1, srl(INTER, 1, NOW - 1000, NOW + 100, []))
A6, B6 = r6.mkpeer(NA, "A"), r6.mkpeer(NB, "B"); B6.store.d[INTER.kid]["nxt"] = NOW + 100; handshake(A6, B6); B6.clock.advance(100 + SRL_GRACE + 10)
T(G, "S1-02", "Reproducir: la sesion sobrevive a la caducidad de la lista", "codigo R6; sesion establecida", "pasa Next_Update mas la gracia; nadie entrega una lista nueva", "nada cierra la sesion: True", "nada cierra la sesion: %s" % (not hasattr(B6, "tick")),
  dem="PROBLEMA REPRODUCIDO: en R6 solo se revalidaba al llegar una lista nueva; no existia revalidacion periodica.")
A, B = mkpeer(NA, "A", mode="SYNCED"), mkpeer(NB, "B", base=short, mode="SYNCED"); hs = handshake(A, B)
T(G, "S1-03", "Revalidacion periodica", "sesion establecida; lista de B con Next_Update = t0 + 100", "revalidacion a t0+300 (GRACE); a t0 + 100 + 24 h + 200", "OK|sesion mantenida|sesion cerrada: C24 sin lista de revocacion vigente del emisor (EXPIRED)",
  "%s|%s|%s" % (hs, B.tick(300), B.tick(SRL_GRACE)))
A, B = mkpeer(NA, "A", mode="SYNCED"), mkpeer(NB, "B", mode="SYNCED"); handshake(A, B); t1 = B.tick(T_SESSION_MAX)
T(G, "S1-04", "Vida maxima de la sesion", "sesion establecida, listas vigentes", "24 h exactas; 300 s mas", "sesion mantenida|sesion cerrada: vida maxima de sesion", t1 + "|" + B.tick(300))
A, B = mkpeer(NA, "A", mode="SYNCED"), mkpeer(NB, "B", base=short, mode="SYNCED"); B.clock.advance(200)
T(G, "S1-05", "Riesgo durante la gracia", "la CA ya revoco a A en una lista nueva que B no ha recibido; B esta en GRACE", "A inicia un handshake", "OK; avisos de B: 1", "%s; avisos de B: %d" % (handshake(A, B), len(B.store.warn)),
  dem="RIESGO ABIERTO Y DECLARADO: durante GRACE se acepta a un revocado reciente si la lista nueva no ha llegado.")

# ============================================================ N: lista de vecinos canonica; L00
G = "N_lista_canonica_y_L00"
DEM[G] = "El analizador de referencia da ese codigo; los mismos certificados se pasan a Go en el grupo G."
NODEM[G] = "L00 filtra por un Switch_ID que el emisor declara sin autenticar: no frena a quien suplanta el identificador de un vecino."
def nbcert(ids, serial): return r5.cert(INTER, 3, serial, NA.pk, r3.xpub(r6.dh_priv(NA)), NB_, NA_, r5.tlv(1, False, b"".join(ids)))
ids2 = sorted([NB.id, NC.id]); c_uns = nbcert(ids2[::-1], 2301); c_dup = nbcert([NB.id, NB.id], 2302); c_25 = nbcert(sorted(H(bytes([i])) for i in range(25)), 2303); c_24 = nbcert(sorted(H(bytes([i])) for i in range(24)), 2304)
RES[G] = dict(regla="Allowed_Neighbors: Switch_ID de 32 bytes en orden estrictamente creciente, sin repetir, 24 como maximo", pruebas=[])
T(G, "N1-01", "Reproducir: lista no canonica aceptada", "analizador de la ronda 5", "lista desordenada; lista con un identificador repetido", "aceptadas: 2 de 2", "aceptadas: %d de 2" % sum(not isinstance(r5.parse(c), str) for c in (c_uns, c_dup)), dem="PROBLEMA REPRODUCIDO.")
T(G, "N1-02", "Lista canonica obligatoria", "analizador R6.1", "desordenada; repetida; 25 vecinos; 24 vecinos", "C14 Allowed_Neighbors no canonica|C14 Allowed_Neighbors no canonica|C14 Allowed_Neighbors mal formada|aceptada",
  "|".join(parse(c) if isinstance(parse(c), str) else "aceptada" for c in (c_uns, c_dup, c_25, c_24)))
M_, B_ = mkpeer(NM, "M"), mkpeer(NB, "B"); v = handshake(M_, B_)
T(G, "N1-03", "L00: el desconocido no cuesta nada", "M, con certificado valido, no es vecino de B", "M envia K-HELLO a B", "B rechaza: L00 Switch_ID fuera de mi lista de vecinos; operaciones X25519 de B: 0", "%s; operaciones X25519 de B: %d" % (v, B_.dh_ops),
  dem="Antes de L00, B hacia un X25519 y validaba una cadena de certificados para rechazar a M (R6: '%s')." % r6.handshake(r6.mkpeer(NM, "M"), r6.mkpeer(NB, "B")))
class Evil(Peer):                                        # atacante: no se aplica L00 a si mismo
    def on_hello(s, rec): return r6.Peer.on_hello(s, rec)
ckm = Clock(NOW); M_ = Evil(NM, ckm, mkstore(ckm), 1, 41, random.Random("M").randbytes); B_ = mkpeer(NB, "B")
M_.node = type("X", (), dict(id=NA.id, sk=NM.sk, name="M"))(); v = handshake(M_, B_)
T(G, "N1-04", "Suplantar el identificador de un vecino", "M declara en su K-HELLO el Switch_ID de A", "handshake", "B rechaza: L03 Switch_ID; operaciones X25519 de B: 1", "%s; operaciones X25519 de B: %d" % (v, B_.dh_ops),
  dem="RIESGO ABIERTO: quien declara el identificador de un vecino pasa L00 y obliga a un X25519 y a validar su cadena antes de caer.")

# ============================================================ R: anuncio de ruta v4 y cache de certificados
G = "R_ruta_v4_y_cache"
DEM[G] = "El verificador de referencia da ese codigo sobre anuncios v4 firmados reales."
NODEM[G] = "Solo las reglas sin estado (R1-R12, R8, R22). Las reglas de frescura R13-R21 no estan portadas al formato v4."
D4S, D4H, BL4 = pad16(b"KKUET-ROUTE-v4"), pad16(b"KKUET-RBH-v4"), 184
INF = 0xFFFF
def sat(a, b): return INF if (a == INF or b == INF or a + b >= INF) else a + b
def append4(node, upd, nxt, lsid, rev, oc, ic, cert=None, force_cum=None):
    t, e, q, bl = upd; ph = b"\x00" * 32; cum = 0; hdr = t + struct.pack(">QH", e, q)
    for i, (b_, sg) in enumerate(bl): ph = H(D4H + D4S + hdr + bytes([i]) + ph + b_ + sg)
    if bl: pin, pcum = struct.unpack(">HH", bl[-1][0][84:88]); cum = sat(pcum, max(pin, oc))
    if force_cum is not None: cum = force_cum
    b_ = node.id + nxt + lsid + struct.pack(">HHHH", rev, oc, ic, cum) + r5.cert_hash(cert or CERT[node.id])
    return (t, e, q, bl + [(b_, node.sk.sign(D4S + hdr + bytes([len(bl)]) + ph + b_))])
def encode4(u): return u[0] + struct.pack(">QHBB", u[1], u[2], len(u[3]), 0) + b"".join(x + y for x, y in u[3])
def verify4(u, me, neighbor, lsid, cost, cache, clock, store, my_cert):
    """Devuelve (codigo, metrica, [(signer, cert_hash) que faltan]). 0 = aceptado; 30 = pendiente: faltan certificados."""
    if len(u) < 44 or u[43] != 0 or not 1 <= u[42] <= 32 or len(u) != 44 + BL4 * u[42]: return 1, INF, []
    if u[40:42] == b"\x00\x00": return 2, INF, []
    n = u[42]; blocks = [u[44 + BL4 * i:44 + BL4 * (i + 1)] for i in range(n)]
    miss = [(b[:32], b[88:120]) for b in blocks if b[88:120] not in cache]
    if miss: return 30, INF, miss
    ph = b"\x00" * 32; seen = set(); certs = []; pn = pin = pcum = None
    for i, blk in enumerate(blocks):
        b, sg = blk[:120], blk[120:]; signer, nxt = b[:32], b[32:64]; oc, ic, cum = struct.unpack(">HHH", b[82:88])
        if i == 0:
            if signer != u[:32] or oc != 0 or cum != 0: return 3, INF, []
        else:
            if signer != pn: return 4, INF, []
            if oc < 1: return 6, INF, []
            if cum != sat(pcum, max(pin, oc)): return 7, INF, []
        if ic < 1: return 6, INF, []
        if signer in seen or signer == me: return 5, INF, []
        seen.add(signer); raw = cache[b[88:120]]
        if validate(raw, CH, clock, store) != "OK" or parse(raw)["subject"] != signer: return 8, INF, []
        si = D4S + u[:42] + bytes([i]) + ph + b
        if not strict_ok(parse(raw)["pk"], si, sg): return 9, INF, []
        ph = H(D4H + si + sg); certs.append(raw); pn, pin, pcum = nxt, ic, cum
    if pn != me: return 10, INF, []
    if blocks[-1][:32] != neighbor: return 11, INF, []
    if blocks[-1][64:80] != lsid: return 12, INF, []
    certs.append(my_cert)
    if any(l07(x, y) != "OK" for x, y in zip(certs, certs[1:])): return 22, INF, []
    return 0, sat(pcum, max(pin, cost)), []
LSX = H(b"lsid de prueba")[:16]; org = (NA.id, r3.E0, r3.Q0, [])
u_abc = append4(NB, append4(NA, org, NB.id, LSX, 0, 0, 200), NC.id, LSX, 0, 200, 400)
u_fake = append4(NB, append4(NA, append4(NE, (NE.id, r3.E0, r3.Q0, []), NA.id, LSX, 0, 0, 1), NB.id, LSX, 0, 1, 1), NC.id, LSX, 0, 1, 400)
ck = Clock(NOW); st = mkstore(ck); ALLC = {r5.cert_hash(c): c for c in CERT.values()}
RES[G] = dict(formato_bloque_v4="Signer(32) || Next(32) || Link_Session_ID(16) || Block_Rev(2) || Out_Cost(2) || In_Cost(2) || Cumulative(2) || Cert_Hash(32) || Firma(64) = 184 bytes",
    sig_input="'KKUET-ROUTE-v4' || 0x00 0x00 || Target(32) || Epoca(8) || Secuencia(2) || indice(1) || Prev_Block_Hash(32) || bloque[0..119]  = 211 bytes",
    prev_block_hash="SHA-256('KKUET-RBH-v4' || 0x00x4 || SigInput anterior || firma anterior)",
    mensajes={"0x60": "CERT_REQ: Subject_ID (32) || Cert_Hash (32)", "0x61": "CERT_BUNDLE: N (1) || N x [longitud (2) || certificado] || K (1) || K x [Issuer_Key_ID (32) || SRL_Number (8)]; N = 0 si no se tiene",
              "0x62": "CERT_STATUS: Cert_Hash (32) || codigo (1)"}, vector=dict(anuncio_A_B_C=hx(encode4(u_abc)), len=len(encode4(u_abc))), pruebas=[])
T(G, "R4-01", "Ruta de dos bloques con la cache completa", "C tiene los certificados de A y B", "anuncio A-B-C", "(0, 600, 0)", str(tuple(x if not isinstance(x, list) else len(x) for x in verify4(encode4(u_abc), NC.id, NB.id, LSX, 250, ALLC, ck, st, CERT[NC.id]))))
only_b = {r5.cert_hash(CERT[NB.id]): CERT[NB.id]}; c_, m_, miss = verify4(encode4(u_abc), NC.id, NB.id, LSX, 250, only_b, ck, st, CERT[NC.id])
T(G, "R4-02", "Falta un certificado", "C solo tiene el de B", "anuncio A-B-C", "codigo 30; falta el de A: True; metrica 65535", "codigo %d; falta el de A: %s; metrica %d" % (c_, [NAMES[s] for s, _ in miss] == ["A"], m_),
  dem="La ruta queda pendiente y sin metrica utilizable: nunca se acepta a medias.")
T(G, "R4-03", "Adyacencia no autorizada dentro del camino", "E-A no estan autorizados entre si", "anuncio E-A-B-C con todos los certificados", "22", str(verify4(encode4(u_fake), NC.id, NB.id, LSX, 250, ALLC, ck, st, CERT[NC.id])[0]))
alt = r6.mkcert(NA, neigh=[NB, NC], serial=2401); swap = dict(ALLC); swap[r5.cert_hash(alt)] = alt
u_alt = append4(NB, append4(NA, org, NB.id, LSX, 0, 0, 200, cert=alt), NC.id, LSX, 0, 200, 400); only_old = dict(ALLC)
T(G, "R4-04", "El bloque fija que certificado vale", "A tiene dos certificados validos con listas distintas; firma con el segundo", "C tiene solo el primero en cache; despues tambien el segundo", "30|0", "%d|%d" % (verify4(encode4(u_alt), NC.id, NB.id, LSX, 250, only_old, ck, st, CERT[NC.id])[0], verify4(encode4(u_alt), NC.id, NB.id, LSX, 250, swap, ck, st, CERT[NC.id])[0]),
  dem="Cert_Hash va dentro de lo firmado: el verificador no puede elegir otro certificado del mismo firmante.")
ck2 = Clock(NOW); st2 = mkstore(ck2, extra=[r6.S_REV_B])
T(G, "R4-05", "Certificado en cache revocado despues", "el certificado de B esta en cache; llega una lista que lo revoca", "anuncio A-B-C", "8", str(verify4(encode4(u_abc), NC.id, NB.id, LSX, 250, ALLC, ck2, st2, CERT[NC.id])[0]),
  dem="La cache guarda bytes, no veredictos: vigencia y revocacion se reevaluan en cada uso.")
bad = bytearray(encode4(u_abc)); bad[44 + 100] ^= 1
T(G, "R4-06", "Cert_Hash alterado en transito", "anuncio valido", "un bit del Cert_Hash del bloque 0", "30", str(verify4(bytes(bad), NC.id, NB.id, LSX, 250, ALLC, ck, st, CERT[NC.id])[0]), dem="Un hash alterado apunta a un certificado inexistente; si existiera, la firma fallaria (R9).")

# ============================================================ I: sustitucion de sesion tras reinicio (Python-Python)
G = "I_sesion_tras_reinicio"
DEM[G] = "Dos instancias de la referencia Python; criptografia real."; NODEM[G] = "Misma implementacion en ambos lados."
A, B = mkpeer(NA, "A"), mkpeer(NB, "B"); handshake(A, B); sessions = {NA.id: B}; old_frame = A.send(0x10, b"antes del reinicio")
A2 = mkpeer(NA, "A tras reinicio", boot=42); Bn = mkpeer(NB, "B nueva"); bad_hs = handshake(A2, Bn, {"conf_i": lambda r: r6.flipb(r, 10)})
keep = sessions[NA.id] is B and B.recv(old_frame)[0] == "OK"
A2 = mkpeer(NA, "A tras reinicio 2", boot=42); Bn = mkpeer(NB, "B nueva 2"); ok = handshake(A2, Bn)
if ok == "OK": sessions[NA.id] = Bn
RES[G] = dict(regla="un K-HELLO de un vecino con sesion activa abre un handshake nuevo en paralelo; la sesion antigua solo se sustituye cuando el nuevo CONFIRM verifica", pruebas=[])
T(G, "I1-01", "Handshake nuevo que falla no tira la sesion", "sesion A-B activa", "llega un handshake 'de A' con CONFIRM invalido", "B rechaza: L06 CONFIRM; la sesion antigua sigue y acepta tramas: True", "%s; la sesion antigua sigue y acepta tramas: %s" % (bad_hs, keep),
  dem="Un atacante no puede cerrar una sesion ajena enviando un handshake a medias.")
T(G, "I1-02", "Reinicio de A y sesion nueva", "A reinicia con Boot_Counter 42", "handshake completo; despues llega una trama de la sesion antigua", "OK; LSID distinto: True; trama antigua en la sesion nueva: E_TAG",
  "%s; LSID distinto: %s; trama antigua en la sesion nueva: %s" % (ok, Bn.lsid != B.lsid, Bn.recv(A.send(0x10, b"vieja"))[0]))
A, B = mkpeer(NA, "A"), mkpeer(NB, "B"); handshake(A, B); A.txp = 254
T(G, "I1-03", "Fase maxima en el emisor", "fase de envio 254", "se pide otro cambio de fase", "fase maxima: requiere handshake completo", A.rekey())

# ============================================================ G: paridad e interoperabilidad con Go
G = "G_go"
DEM[G] = "Python (OpenSSL) y Go (biblioteca nativa y verificacion estricta propia) dan el mismo veredicto o completan el intercambio."
NODEM[G] = "Mismo autor en ambas: NO es una implementacion independiente. Tuberias locales. Go no implementa la persistencia KKS3, los testigos ni las reglas de frescura."
HAVE = os.path.exists(BIN)
RES[G] = dict(binario="presente" if HAVE else "AUSENTE: grupo no ejecutado", pruebas=[])
class Go:
    def __init__(s, role, node, srls=None, cost=250, port=4, boot=17, mode="UNSYNCED", cert=None):
        cfg = dict(Role=role, Seed=hx(node.seed), Mode=mode, Chain=[hx(c) for c in [cert or CERT[node.id], c_int, c_root]], Roots=[hx(ROOT.kid)], Srls=[hx(x) for x in (srls or [S_ROOT1, S_INT1])], Rtc=NOW, Floor=0, Port=port, Boot=boot, LocalCost=cost)
        s.f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False); json.dump(cfg, s.f); s.f.close()
        s.p = subprocess.Popen([BIN, "peer", s.f.name], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    def send(s, b):
        try: s.p.stdin.write(struct.pack(">I", len(b)) + b); s.p.stdin.flush()
        except (BrokenPipeError, ValueError): pass
    def recv(s):
        h = s.p.stdout.read(4)
        return None if len(h) < 4 else s.p.stdout.read(struct.unpack(">I", h)[0])
    def tick(s, dt): s.send(b"\xfe" + struct.pack(">Q", dt))
    def close(s):
        try: s.p.stdin.close()
        except Exception: pass
        err = s.p.stderr.read().decode(); s.p.wait(); os.unlink(s.f.name); return json.loads(err.strip().splitlines()[-1])
hs_go = r6.hs_go
def bundle(certs, refs=()): return bytes([0x61, len(certs)]) + b"".join(struct.pack(">H", len(c)) + c for c in certs) + bytes([len(refs)]) + b"".join(k + struct.pack(">Q", n) for k, n in refs)
def serve(py, go, wire, have, srls=None, refs=()):
    """Python envia un anuncio y atiende las peticiones de Go hasta recibir ROUTE_RESULT."""
    log = []; go.send(py.send(0x11, b"\x40" + wire))
    for _ in range(40):
        f = go.recv()
        if f is None: return "Go cerro", log
        r, ft, pt = py.recv(f)
        if pt[0] == 0x60: log.append("CERT_REQ " + NAMES.get(pt[1:33], "?")); c = have.get(pt[33:65]); go.send(py.send(0x11, bundle([c] if c else [], refs)))
        elif pt[0] == 0x62: log.append("CERT_STATUS %d" % pt[33])
        elif pt[0] == 0x31: log.append("SRL_REQ"); go.send(py.send(0x11, b"\x32" + srls[pt[1:33]]))
        elif pt[0] == 0x30: log.append("SRL_ADVERT %d" % struct.unpack(">Q", pt[33:41])[0])
        elif pt[0] == 0x41: return "codigo %d, metrica %d" % (pt[1], struct.unpack(">H", pt[2:4])[0]), log
    return "sin resultado", log
if HAVE:
    VA, VB = mkpeer(NA, "vec A"), mkpeer(NB, "vec B", port=4, boot=17); handshake(VA, VB)
    f0 = r5.seal(VA.k["i2r"], 0x10, 0, 0, b"KKUET R6.1 frame 0"); k1 = r5.ratchet(VA.k["i2r"]); f1 = r5.seal(k1, 0x10, 1, 0, b"KKUET R6.1 frame, phase 1")
    ids = [NB.id, NC.id, ND.id, NE.id]; wv = r5.Wit(NB); bodyv, sigv = r5.ckpt(NA, 41, 1, 0, H(b"estado"), r5.wset_hash(4, 1, ids)); rcv = wv.accept(bodyv, sigv, 4, 1, ids)
    mk = lambda pk, serial, **kw: r5.cert(INTER, 3, serial, pk, r3.xpub(r6.dh_priv(NA)), NB_, NA_, r5.tlv(1, False, NB.id), **kw)
    NEG = [("valido", CERT[NA.id]), ("bit alterado", r6.flipb(CERT[NA.id], 150)), ("PK_ID = identidad", mk(r2.ID_B, 2501)), ("PK_ID no canonica", mk(r2.ID_NONCANON, 2502)), ("PK_ID de orden mixto", mk(r2.Amix_b, 2503)),
           ("PK_ID de orden 8", mk(r2.T8_b, 2504)), ("vecinos desordenados", c_uns), ("vecinos repetidos", c_dup), ("25 vecinos", c_25), ("24 vecinos", c_24), ("byte sobrante", CERT[NA.id] + b"\x00"),
           ("version 2", mk(NA.pk, 2505, version=2)), ("extension critica desconocida", r5.cert(INTER, 3, 2506, NA.pk, r3.xpub(r6.dh_priv(NA)), NB_, NA_, r5.tlv(0x70, True, b"x"))),
           ("extensiones desordenadas", r5.cert(INTER, 3, 2507, NA.pk, r3.xpub(r6.dh_priv(NA)), NB_, NA_, r5.tlv(4, False, b"x") + r5.tlv(1, False, NB.id))), ("sin PK_DH", r5.cert(INTER, 3, 2508, NA.pk, bytes(32), NB_, NA_)),
           ("Subject_ID ajeno", mk(NA.pk, 2509, subject=NB.id)), ("emisor desconocido", r5.cert(ROGUE, 3, 2510, NA.pk, r3.xpub(r6.dh_priv(NA)), NB_, NA_)), ("caducado", r5.cert(INTER, 3, 2511, NA.pk, r3.xpub(r6.dh_priv(NA)), NB_, NOW - 10)),
           ("aun no valido", r5.cert(INTER, 3, 2512, NA.pk, r3.xpub(r6.dh_priv(NA)), NOW + 10, NA_)), ("revocado", r6.mkcert(NB, serial=2099)), ("firma no canonica S+L", (lambda c: c[:-32] + (int.from_bytes(c[-32:], "little") + r2.L).to_bytes(32, "little"))(CERT[NA.id]))]
    S_REVX = srl(INTER, 5, NOW - 100, FAR, [2099]); ckv = Clock(NOW); stv = mkstore(ckv, extra=[S_REVX]); py_neg = [validate(c, CH, ckv, stv) for _, c in NEG]
    edv = r2.OUT["4_Ed25519"]["vectores"]
    tck = Clock(NOW); tq = tck.on_quorum([(i, v) for i, v in enumerate([NOW, REAL, REAL + 2, REAL + 5])]); py_time = [tq, str(tck.now()), str(tck.floor), tck.check(NB_, NA_) or "", tck.check(NB_, NA_ + 5 * 31536000) or ""]
    tck.advance(T_HOLD_MAX + 1); py_time += [tck.mode, str(tck.restricted()).lower()]
    badw = bytearray(encode4(u_abc)); badw[44 + 100] ^= 1
    routes = [(encode4(u_abc), list(ALLC.values())), (encode4(u_abc), [CERT[NB.id]]), (encode4(u_fake), list(ALLC.values())), (bytes(badw), list(ALLC.values())), (encode4(u_abc)[:-1], list(ALLC.values())),
              (encode4(append4(NB, append4(NA, org, NB.id, LSX, 0, 0, 200), NC.id, LSX, 0, 200, 400, force_cum=5)), list(ALLC.values()))]
    ckr = Clock(NOW); str_ = mkstore(ckr, extra=[r6.S_REV_B])
    def pyr(w, cache, st_=None, ck_=None):
        c, m, mi = verify4(w, NC.id, NB.id, LSX, 250, {r5.cert_hash(x): x for x in cache}, ck_ or ck, st_ or st, CERT[NC.id]); return "%d/%d/%d" % (c, m, len(mi))
    vin = dict(hello_i=hx(VA.h), hello_r=hx(VB.h), eph_i_priv=hx(VA.eph), eph_r_pub=hx(r3.xpub(VB.eph)), pt0="KKUET R6.1 frame 0", pt1="KKUET R6.1 frame, phase 1", now=NOW, roots=[hx(ROOT.kid)], chain=[hx(c_int), hx(c_root)],
        srls=[hx(S_ROOT1), hx(S_INT1), hx(S_REVX), hx(srl(INTER, 4, NOW, FAR, []))], certs=[hx(c) for _, c in NEG], ed=[dict(pk=v["pk"], msg=v["msg"], sig=v["sig"]) for v in edv],
        ckpt=hx(bodyv), receipt=hx(rcv), witness_pk=hx(NB.pk), time=dict(vals=[NOW, REAL, REAL + 2, REAL + 5], f=1, rtc=NOW, floor=0, checks=[[NB_, NA_], [NB_, NA_ + 5 * 31536000]], advance=T_HOLD_MAX + 1),
        routes=[dict(wire=hx(w), cache=[hx(c) for c in cs], my_cert=hx(CERT[NC.id]), neigh=hx(NB.id), lsid=hx(LSX), cost=250) for w, cs in routes])
    tf = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False); json.dump(vin, tf); tf.close()
    gv = json.loads(subprocess.run([BIN, "vectors", tf.name], capture_output=True, text=True).stdout); os.unlink(tf.name)
    pv = dict(TH=hx(VA.TH), PRK=hx(VA.prk), k_enc_i2r=hx(VA.k["i2r"]), k_enc_r2i=hx(VA.k["r2i"]), k_conf=hx(VA.k["conf"]), k_tok_i2r=hx(VA.k["tok_i2r"]), k_tok_r2i=hx(VA.k["tok_r2i"]), k_ack_i2r=hx(VA.k["ack_i2r"]), k_ack_r2i=hx(VA.k["ack_r2i"]),
        LSID=hx(VA.lsid), confirm_i=hx(HM(VA.k["conf"], b"I" + VA.TH)), confirm_r=hx(HM(VA.k["conf"], b"R" + VA.TH)), k_enc_i2r_fase1=hx(k1), trama_fase0_ctr0=hx(f0), trama_fase1_ctr0=hx(f1),
        checkpoint_id=hx(r5.ck_id(bodyv)), receipt_ok=True, cert_hash=[hx(r5.cert_hash(c)) for _, c in NEG])
    diff = [k for k in pv if gv.get(k) != pv[k]]
    RES[G]["vector_r61"] = dict(entrada=vin, python=pv, go=gv)
    T(G, "G-01", "Vectores recalculados por Go", "handshake v2, las nueve claves, CONFIRM, tramas, hashes de certificado, checkpoint y recibo", "ninguno", "campos iguales: %d de %d; distintos: []" % (len(pv), len(pv)), "campos iguales: %d de %d; distintos: %s" % (len(pv) - len(diff), len(pv), diff))
    ed_py = [v["KKUET_ref"] for v in edv]; ed_diff = [v["caso"][:3] for v, g_ in zip(edv, gv["ed"]) if v["KKUET_ref"] != g_]
    T(G, "G-02", "Verificacion estricta de Ed25519 en Go", "los 18 vectores de la ronda 2: 1 valido y 17 negativos", "S no canonico, orden pequeno, orden mixto, codificaciones invalidas", "veredictos iguales: 18 de 18; distintos: []", "veredictos iguales: %d de 18; distintos: %s" % (18 - len(ed_diff), ed_diff),
      dem="Go rechaza los mismos 17 y por la misma regla V1-V5 que la referencia Python.")
    cd = [n for (n, _), p, g_ in zip(NEG, py_neg, gv["cert_valid"]) if p != g_]
    RES[G]["certificados_negativos"] = [dict(caso=n, python=p, go=g_) for (n, _), p, g_ in zip(NEG, py_neg, gv["cert_valid"])]
    T(G, "G-03", "Paridad del validador de certificados", "%d certificados: 2 validos y %d defectuosos" % (len(NEG), len(NEG) - 2), "claves malformadas, listas no canonicas, extensiones, fechas, revocacion, firma no canonica", "codigos iguales: %d de %d; distintos: []" % (len(NEG), len(NEG)),
      "codigos iguales: %d de %d; distintos: %s" % (len(NEG) - len(cd), len(NEG), cd))
    T(G, "G-04", "Paridad del modelo de reloj", "quorum con un testigo atrasado; dos comprobaciones de vigencia; 72 h y 1 s sin quorum", "ninguno", "iguales: True", "iguales: %s" % (py_time == gv["time"]), nodem=NODEM[G] + " Python: %s" % py_time)
    py_routes = [pyr(*routes[0]), pyr(*routes[1]), pyr(*routes[2]), pyr(*routes[3]), pyr(*routes[4]), pyr(*routes[5])]
    RES[G]["rutas_v4"] = dict(casos=["valida", "falta un certificado", "adyacencia no autorizada", "Cert_Hash alterado", "truncada", "acumulado incoherente"], python=py_routes, go=gv["routes"])
    T(G, "G-05", "Paridad del verificador de rutas v4", "6 anuncios de 2 y 3 bloques", "valido; sin un certificado; adyacencia no autorizada; hash alterado; truncado; acumulado incoherente", "iguales: True; codigos: 0,30,22,30,1,7",
      "iguales: %s; codigos: %s" % (py_routes == gv["routes"], ",".join(x.split("/")[0] for x in gv["routes"])))
    # --- sesiones vivas
    py = mkpeer(NA, "g A"); go = Go("R", NB); v = hs_go(py, go, "I", tamper={"certs": lambda r: pre(3, r[3:] + b"\x00")}); sm = go.close()
    T(G, "G-06", "CERT_CHAIN con un byte sobrante", "handshake en curso", "Python anade un byte tras el ultimo certificado", "Go cerro; Go: L01 registro de certificados", "%s; Go: %s" % (v, sm["handshake"]), dem="Corregido: el Go de la ronda 6 lo aceptaba.")
    py = mkpeer(NM, "g M"); go = Go("R", NB); v = hs_go(py, go, "I", ignore=True); sm = go.close()
    T(G, "G-07", "L00 en Go", "M no es vecino de B", "M envia K-HELLO", "Go cerro; Go: L00 Switch_ID fuera de mi lista de vecinos; X25519 en Go: 0", "%s; Go: %s; X25519 en Go: %d" % (v, sm["handshake"], sm["dh_ops"]))
    S9 = srl(INTER, 9, NOW, FAR, [9999])
    py = mkpeer(NB, "g B", port=4, boot=17, extra=[S9]); go = Go("I", NC, port=2, boot=7); v = hs_go(py, go, "R")
    w = encode4(append4(NB, append4(NA, org, NB.id, LSX, 0, 0, 200), NC.id, py.lsid, 0, 200, 400)); r1, log1 = serve(py, go, w, ALLC, srls={INTER.kid: S9}, refs=[(INTER.kid, 9)])
    T(G, "G-08", "Ruta de dos bloques con peticion de certificado y de lista", "Go actua como C; no tiene el certificado de A; su lista de la intermedia es la 1 y el lote referencia la 9", "Python (B) envia el anuncio A-B-C",
      "OK|codigo 0, metrica 600|CERT_REQ A, CERT_STATUS 0, SRL_REQ, SRL_ADVERT 9", "%s|%s|%s" % (v, r1, ", ".join(log1)))
    wf = encode4(append4(NB, append4(NA, append4(NE, (NE.id, r3.E0, r3.Q0, []), NA.id, LSX, 0, 0, 1), NB.id, LSX, 0, 1, 1), NC.id, py.lsid, 0, 1, 400)); r2_, log2 = serve(py, go, wf, ALLC)
    T(G, "G-09", "Ruta de tres bloques con una adyacencia no autorizada", "misma sesion; Go pide el certificado de E", "anuncio E-A-B-C", "codigo 22, metrica 65535|CERT_REQ E, CERT_STATUS 0", "%s|%s" % (r2_, ", ".join(log2)))
    wm = encode4(append4(NB, append4(ND, (ND.id, r3.E0, r3.Q0, []), NB.id, LSX, 0, 0, 5), NC.id, py.lsid, 0, 5, 400)); r3_, log3 = serve(py, go, wm, {})
    T(G, "G-10", "El vecino no entrega el certificado", "misma sesion; Go no tiene el certificado de D", "Python responde con un lote vacio", "codigo 30, metrica 65535|CERT_REQ D", "%s|%s" % (r3_, ", ".join(log3)), dem="Sin certificado la ruta se rechaza; no hay aceptacion parcial.")
    go.send(py.send(0x11, b"\x32" + srl(INTER, 10, NOW, FAR, [SER[NA]]))); py.recv(go.recv()); r4_, log4 = serve(py, go, w, ALLC); sm = go.close()
    T(G, "G-11", "Firmante revocado con su certificado ya en cache", "misma sesion; llega la lista 10, que revoca a A", "el mismo anuncio A-B-C de antes", "codigo 8, metrica 65535", r4_)
    py = mkpeer(NA, "g A2"); go = Go("R", NB); hs_go(py, go, "I"); frames = []
    for i in range(5000):
        f = py.send(0x10, b"n"); frames.append(f); go.send(f); py.recv(go.recv())
    go.send(frames[100]); go.send(frames[4990]); go.send(py.send(0x10, b"fin")); last = py.recv(go.recv())[0]; sm = go.close()
    T(G, "G-12", "Ventana anti-replay acotada en Go", "5000 tramas aceptadas", "se repiten la 100 y la 4990", "E_REPLAY_OLD=1, E_REPLAY_DUP=1; sigue respondiendo: OK; bits de ventana: 2048",
      "E_REPLAY_OLD=%d, E_REPLAY_DUP=%d; sigue respondiendo: %s; bits de ventana: %d" % (sm["errores"].get("E_REPLAY_OLD", 0), sm["errores"].get("E_REPLAY_DUP", 0), last, sm["ventana_antirreplay_bits"]), dem="Corregido: el Go de la ronda 6 guardaba cada contador en un mapa sin limite.")
    py = mkpeer(NA, "g A3"); go = Go("R", NB); hs_go(py, go, "I"); okp = 0
    for i in range(254):
        py.rekey(); go.send(py.send(0x10, b"p")); okp += py.recv(go.recv(), i)[0] == "OK"
    rk = py.rekey(); k255 = r5.ratchet(py.txk); go.send(r5.seal(k255, 0x10, 255, 0, b"x")); go.send(py.send(0x10, b"sigue")); alive = py.recv(go.recv(), 300)[0]; sm = go.close()
    T(G, "G-13", "Ciclo completo de fases", "fase 0", "254 cambios de fase con eco; se pide el 255; se fuerza una trama con fase 255", "ecos correctos: 254; Python: fase maxima: requiere handshake completo; Go: E_PHASE=1, fase 254; sigue: OK",
      "ecos correctos: %d; Python: %s; Go: E_PHASE=%d, fase %d; sigue: %s" % (okp, rk, sm["errores"].get("E_PHASE", 0), sm["fase_rx"], alive))
    py = mkpeer(NA, "g A4"); go = Go("R", NB, srls=[S_ROOT1, srl(INTER, 1, NOW - 1000, NOW + 100, [])], mode="SYNCED"); hs_go(py, go, "I"); go.tick(300); go.send(py.send(0x10, b"en gracia")); e1 = py.recv(go.recv())[0]; go.tick(SRL_GRACE); gone = go.recv() is None; sm = go.close()
    T(G, "G-14", "Revalidacion periodica en Go", "lista de Go con Next_Update = t0 + 100", "reloj a t0+300 (GRACE); despues mas alla de la gracia", "en GRACE responde: OK; avisos > 0: True; despues: sesion cerrada: C24 sin lista de revocacion vigente del emisor (EXPIRED)",
      "en GRACE responde: %s; avisos > 0: %s; despues: %s" % (e1, sm["avisos"] > 0, sm["eventos"][-1] if gone else "sigue"))
    py = mkpeer(NA, "g A5"); go = Go("R", NB, mode="SYNCED"); hs_go(py, go, "I"); go.tick(T_SESSION_MAX + 1); gone = go.recv() is None; sm = go.close()
    T(G, "G-15", "Vida maxima de sesion en Go", "sesion establecida", "pasan 24 h y 1 s", "sesion cerrada: vida maxima de sesion", sm["eventos"][-1] if gone else "sigue")
    py = mkpeer(NA, "g A6"); go = Go("R", NB); hs_go(py, go, "I"); go.tick(T_BOOT + 1); go.send(py.send(0x10, b"datos")); go.send(py.send(0x11, b"\x20" + r6.NONCE)); r_, ft, pt = py.recv(go.recv()); sm = go.close()
    T(G, "G-16", "Sesion restringida en Go", "Go sin hora autenticada", "pasan 601 s; se envian datos y una peticion de hora", "datos sin respuesta (M03=1); hora respondida: True", "datos sin respuesta (M03=%d); hora respondida: %s" % (sm["errores"].get("M03 sesion restringida", 0), pt[0] == 0x21))
    py = mkpeer(NA, "g A7"); go = Go("R", NB); v = hs_go(py, go, "I"); go.send(py.send(0x10, b"ping")); e = py.recv(go.recv()); sm = go.close()
    T(G, "G-17", "Regresion: handshake y eco de la ronda 6", "ambos roles", "trama de datos", "OK; echo:ping; mismo LSID: True", "%s; %s; mismo LSID: %s" % (v, e[2].decode(), sm["LSID"] == hx(py.lsid)))

tot = sum(len(v["pruebas"]) for v in RES.values()); okc = sum(p["coincide"] for v in RES.values() for p in v["pruebas"])
RES["resumen"] = dict(pruebas_r61=tot, coinciden_con_lo_esperado=okc, por_grupo={k: "%d/%d" % (sum(p["coincide"] for p in v["pruebas"]), len(v["pruebas"])) for k, v in RES.items() if isinstance(v, dict) and "pruebas" in v},
    aviso="'Coincide' = el resultado es el que la especificacion predice, incluidos los casos en que predice que el ataque FUNCIONA.",
    nota_r6="El grupo X de kkuet_vectors_r6.py se ejecuto contra el binario Go de la ronda 6; el binario actual cambia el protocolo (L00, rutas v4) y no es compatible con ese guion.",
    historial_de_fallos_en_la_primera_ejecucion=[
        "Error de codigo del guion: una variable reutilizada con otro tipo detuvo la primera ejecucion antes del grupo G",
        "P-03: escenario mal planteado; el certificado usado ya estaba caducado segun la cota restaurada y el rechazo salia por C17, no por la lista. Ahora usa un certificado de larga vida",
        "N1-04: el atacante simulado se aplicaba L00 a si mismo y abandonaba; un atacante real no lo haria. Ahora omite esa comprobacion",
        "G-05: dos errores del guion. La lista de revocacion del vector revocaba a B y Go rechazaba con razon las rutas que pasaban por B; y el caso de acumulado incoherente alteraba otro campo. Go y Python coincidian entre si en cinco de los seis casos desde el principio"])
json.dump(RES, sys.stdout, indent=1, ensure_ascii=False)
