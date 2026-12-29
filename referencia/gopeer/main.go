// kkuetpeer - segunda implementacion de los mensajes de KKUET (R6.1), escrita en Go a partir de la especificacion.
// Criptografia: biblioteca estandar de Go (ecdh X25519, sha256, sha512, sha3, hmac, ed25519 solo para firmar),
// golang.org/x/crypto/chacha20poly1305, y verificacion Ed25519 estricta propia en strict.go.
// No comparte codigo con la implementacion Python. Mismo autor: NO es una implementacion independiente.
//
// Modos:  kkuetpeer vectors <entrada.json>     recalcula vectores y veredictos; JSON por stdout
//         kkuetpeer peer <config.json>         actua como un switch; registros con prefijo de 4 bytes por stdin/stdout
// Registro de arnes (NO es protocolo): 0xFE || segundos (8) adelanta el reloj simulado y ejecuta la revalidacion periodica.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/chacha20poly1305"
)

func hx(b []byte) string { return hex.EncodeToString(b) }
func unhx(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
func cat(parts ...[]byte) []byte  { return bytes.Join(parts, nil) }
func h256(parts ...[]byte) []byte { s := sha256.Sum256(cat(parts...)); return s[:] }
func hm(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(cat(parts...))
	return m.Sum(nil)
}
func pad16(s string) []byte   { b := make([]byte, 16); copy(b, s); return b }
func sha3id(pk []byte) []byte { s := sha3.Sum256(pk); return s[:] }
func be16(v uint16) []byte    { b := make([]byte, 2); binary.BigEndian.PutUint16(b, v); return b }
func be64(v uint64) []byte    { b := make([]byte, 8); binary.BigEndian.PutUint64(b, v); return b }
func u16(b []byte) uint16     { return binary.BigEndian.Uint16(b) }
func u64(b []byte) uint64     { return binary.BigEndian.Uint64(b) }

const maxNeighbors = 24

// ---------------------------------------------------------------- KKUET_CERT
type Cert struct {
	Raw, Issuer, Subject, PK, DH, TBS, Sig []byte
	Type                                   byte
	Serial, NB, NA                         uint64
	Ext                                    map[byte][]byte
}

func parseCert(c []byte) (*Cert, string) {
	if len(c) < 226 {
		return nil, "C01 longitud"
	}
	if string(c[:4]) != "KKC1" {
		return nil, "C02 magia"
	}
	if c[4] != 1 {
		return nil, "C03 version"
	}
	if c[5] < 1 || c[5] > 3 {
		return nil, "C04 tipo"
	}
	if c[6] != 0 || c[7] != 0 {
		return nil, "C05 flags reservados"
	}
	el := int(u16(c[160:162]))
	if el > 1024 || len(c) != 226+el {
		return nil, "C01 longitud"
	}
	d := &Cert{Raw: c, Type: c[5], Serial: u64(c[8:16]), Issuer: c[16:48], Subject: c[48:80], PK: c[80:112], DH: c[112:144],
		NB: u64(c[144:152]), NA: u64(c[152:160]), TBS: c[:162+el], Sig: c[162+el:], Ext: map[byte][]byte{}}
	p, last := 162, -1
	for p < 162+el {
		if p+4 > 162+el {
			return nil, "C06 extension truncada"
		}
		t, fl, ln := c[p], c[p+1], int(u16(c[p+2:p+4]))
		if p+4+ln > 162+el {
			return nil, "C06 extension truncada"
		}
		if int(t) <= last {
			return nil, "C07 extensiones no ordenadas o repetidas"
		}
		if fl > 1 {
			return nil, "C08 flags de extension"
		}
		if t != 1 && t != 2 && t != 4 && fl == 1 {
			return nil, "C09 extension critica desconocida"
		}
		d.Ext[t] = c[p+4 : p+4+ln]
		last = int(t)
		p += 4 + ln
	}
	if !bytes.Equal(d.Subject, sha3id(d.PK)) {
		return nil, "C10 Subject_ID no es SHA3-256(PK_ID)"
	}
	if keyCheck(d.PK) != "" {
		return nil, "C11 PK_ID no valida"
	}
	zero := make([]byte, 32)
	if d.Type == 3 && bytes.Equal(d.DH, zero) {
		return nil, "C12 PK_DH ausente"
	}
	if d.Type != 3 && !bytes.Equal(d.DH, zero) {
		return nil, "C12 PK_DH en un certificado de CA"
	}
	if d.NB > d.NA {
		return nil, "C13 fechas invertidas"
	}
	if v, ok := d.Ext[1]; ok {
		if len(v)%32 != 0 || d.Type != 3 || len(v)/32 > maxNeighbors {
			return nil, "C14 Allowed_Neighbors mal formada"
		}
		for i := 32; i < len(v); i += 32 {
			if bytes.Compare(v[i-32:i], v[i:i+32]) >= 0 {
				return nil, "C14 Allowed_Neighbors no canonica"
			}
		}
	}
	if v, ok := d.Ext[2]; ok && (len(v) != 1 || d.Type == 3) {
		return nil, "C14 Max_Path_Len mal formada"
	}
	return d, ""
}
func certHash(c []byte) []byte { return h256(pad16("KKUET-CERTH-v1"), c) }
func lists(c *Cert, id []byte) bool {
	v, ok := c.Ext[1]
	if !ok {
		return false
	}
	for i := 0; i+32 <= len(v); i += 32 {
		if bytes.Equal(v[i:i+32], id) {
			return true
		}
	}
	return false
}
func l07(a, b *Cert) string {
	if _, ok := a.Ext[1]; !ok {
		return "L07 certificado sin lista de vecinos"
	}
	if _, ok := b.Ext[1]; !ok {
		return "L07 certificado sin lista de vecinos"
	}
	if !lists(a, b.Subject) || !lists(b, a.Subject) {
		return "L07 vecino no autorizado"
	}
	return "OK"
}

// ---------------------------------------------------------------- KKUET_SRL
type SRL struct {
	Raw, Issuer                []byte
	Number, Issued, NextUpdate uint64
	Serials                    map[uint64]bool
}

func parseSRL(s []byte, issuerPK []byte) (*SRL, string) {
	if len(s) < 132 || string(s[:4]) != "KKR1" || s[4] != 1 || s[5] != 0 || s[6] != 0 || s[7] != 0 {
		return nil, "S01 formato"
	}
	n := int(binary.BigEndian.Uint32(s[64:68]))
	if n > 65536 || len(s) != 132+8*n {
		return nil, "S01 formato"
	}
	r := &SRL{Raw: s, Issuer: s[8:40], Number: u64(s[40:48]), Issued: u64(s[48:56]), NextUpdate: u64(s[56:64]), Serials: map[uint64]bool{}}
	var prev uint64
	for i := 0; i < n; i++ {
		v := u64(s[68+8*i : 76+8*i])
		if i > 0 && v <= prev {
			return nil, "S02 series no ordenadas o repetidas"
		}
		r.Serials[v] = true
		prev = v
	}
	if issuerPK == nil || !bytes.Equal(r.Issuer, sha3id(issuerPK)) {
		return nil, "S04 emisor desconocido"
	}
	if !sigOK(issuerPK, cat(pad16("KKUET-SRL-v1"), s[:68+8*n]), s[68+8*n:]) {
		return nil, "S03 firma"
	}
	return r, ""
}

type Trust struct {
	Roots map[string]bool
	Clock *Clock
	Srls  map[string]*SRL
	Cas   map[string][]byte // Key_ID hex -> PK_ID de las CA conocidas
	Warn  []string
}

func (t *Trust) srlState(issuer []byte) string {
	s := t.Srls[hx(issuer)]
	if s == nil {
		return "sin lista"
	}
	n := t.Clock.now()
	if n <= int64(s.NextUpdate) {
		return "FRESH"
	}
	if n <= int64(s.NextUpdate)+srlGrace {
		return "GRACE"
	}
	return "EXPIRED"
}
func (t *Trust) refreshSrlTime() {
	t.Clock.SrlTime = 0
	for _, s := range t.Srls {
		if int64(s.Issued) > t.Clock.SrlTime {
			t.Clock.SrlTime = int64(s.Issued)
		}
	}
}
func (t *Trust) loadSRL(b []byte) string {
	if len(b) < 40 {
		return "S01 formato"
	}
	s, e := parseSRL(b, t.Cas[hx(b[8:40])])
	if e != "" {
		return e
	}
	if t.Clock.Mode != "UNSYNCED" && int64(s.Issued) > t.Clock.now()+skew {
		return "S07 emitida en el futuro"
	}
	if old := t.Srls[hx(s.Issuer)]; old != nil {
		if s.Number < old.Number {
			return "S05 numero no creciente"
		}
		if s.Number == old.Number {
			if bytes.Equal(s.Raw, old.Raw) {
				return "OK (ya la tenia)"
			}
			return "S06 EQUIVOCACION de la CA"
		}
	}
	t.Srls[hx(s.Issuer)] = s
	t.refreshSrlTime()
	return "OK"
}
func (t *Trust) validate(leaf []byte, chain [][]byte) (*Cert, string) {
	d, e := parseCert(leaf)
	if e != "" {
		return nil, e
	}
	if d.Type != 3 {
		return nil, "C15 tipo inesperado"
	}
	top := d
	for depth := 0; ; {
		if e := t.Clock.check(d.NB, d.NA); e != "" {
			return nil, e
		}
		if d.Type == 1 {
			if !bytes.Equal(d.Issuer, d.Subject) || !t.Roots[hx(d.Subject)] {
				return nil, "C18 raiz no confiable"
			}
			if !sigOK(d.PK, cat(pad16("KKUET-CERT-v1"), d.TBS), d.Sig) {
				return nil, "C19 firma"
			}
			return top, "OK"
		}
		var iss *Cert
		for _, c := range chain {
			if p, e := parseCert(c); e == "" && bytes.Equal(p.Subject, d.Issuer) {
				iss = p
			}
		}
		if iss == nil {
			return nil, "C20 emisor no encontrado"
		}
		if iss.Type == 3 {
			return nil, "C21 el emisor no es una CA"
		}
		if !sigOK(iss.PK, cat(pad16("KKUET-CERT-v1"), d.TBS), d.Sig) {
			return nil, "C19 firma"
		}
		st := t.srlState(d.Issuer)
		if st == "sin lista" || st == "EXPIRED" {
			return nil, "C24 sin lista de revocacion vigente del emisor (" + st + ")"
		}
		if st == "GRACE" {
			t.Warn = append(t.Warn, "lista en GRACE")
		}
		if t.Srls[hx(d.Issuer)].Serials[d.Serial] {
			if depth == 0 {
				return nil, "C23 revocado"
			}
			return nil, "C23 emisor revocado"
		}
		depth++
		if depth > 2 {
			return nil, "C22 cadena demasiado larga"
		}
		d = iss
	}
}

// ---------------------------------------------------------------- handshake v2 y tramas
type Keys struct {
	TH, DH, PRK, EncI2R, EncR2I, Conf, TokI2R, TokR2I, AckI2R, AckR2I, LSID []byte
}

func derive(helloI, helloR, dh []byte) *Keys {
	th := h256([]byte("KKUET-LINK-TH-v2"), helloI, helloR)
	prk := hm(th, dh)
	k := func(l string) []byte { return hm(prk, []byte(l), []byte{1}) }
	return &Keys{TH: th, DH: dh, PRK: prk, EncI2R: k("KKUET-LINK enc i2r"), EncR2I: k("KKUET-LINK enc r2i"), Conf: k("KKUET-LINK confirm"),
		TokI2R: k("KKUET-LINK tok i2r"), TokR2I: k("KKUET-LINK tok r2i"), AckI2R: k("KKUET-LINK ack i2r"), AckR2I: k("KKUET-LINK ack r2i"),
		LSID: h256(pad16("KKUET-LSID-v3"), th)[:16]}
}
func ratchet(k []byte) []byte { return hm(k, []byte("KKUET-LINK rekey"), []byte{1}) }
func seal(key []byte, ftype, phase byte, ctr uint64, pt []byte) []byte {
	hdr := cat([]byte{ftype, phase}, be16(uint16(len(pt))), be64(ctr))
	a, _ := chacha20poly1305.New(key)
	return a.Seal(hdr, cat(make([]byte, 4), hdr[4:12]), pt, hdr)
}

const winSize = 2048

type window struct {
	has  bool
	max  uint64
	bits [winSize / 64]uint64
}

func (w *window) get(c uint64) bool { return w.bits[(c%winSize)/64]>>(c%64)&1 == 1 }
func (w *window) set(c uint64, v bool) {
	if v {
		w.bits[(c%winSize)/64] |= 1 << (c % 64)
	} else {
		w.bits[(c%winSize)/64] &^= 1 << (c % 64)
	}
}
func (w *window) check(c uint64) string {
	if !w.has || c > w.max {
		return ""
	}
	if w.max-c >= winSize {
		return "E_REPLAY_OLD"
	}
	if w.get(c) {
		return "E_REPLAY_DUP"
	}
	return ""
}
func (w *window) update(c uint64) {
	if !w.has || c > w.max {
		if !w.has || c-w.max >= winSize {
			w.bits = [winSize / 64]uint64{}
		} else {
			for x := w.max + 1; x < c; x++ {
				w.set(x, false)
			}
		}
		w.max, w.has = c, true
	}
	w.set(c, true)
}

type Rx struct {
	keys     map[int][]byte
	win      map[int]*window
	cur      int
	oldUntil int64
	Errors   map[string]int
	Accepted int
}

func newRx(k0 []byte) *Rx {
	return &Rx{keys: map[int][]byte{0: k0}, win: map[int]*window{0: {}}, oldUntil: -1, Errors: map[string]int{}}
}
func (r *Rx) rx(f []byte, now int64) ([]byte, byte, string) {
	if len(f) < 28 {
		return nil, 0, "E_LEN"
	}
	ftype, phase, plen, ctr := f[0], int(f[1]), int(u16(f[2:4])), u64(f[4:12])
	if ftype != 0x10 && ftype != 0x11 && ftype != 0x12 {
		return nil, 0, "E_TYPE"
	}
	if plen != len(f)-28 {
		return nil, 0, "E_LEN"
	}
	var key []byte
	switch {
	case phase == r.cur:
		key = r.keys[r.cur]
	case phase == r.cur+1 && phase <= 254:
		key = ratchet(r.keys[r.cur])
	case phase == r.cur-1 && r.oldUntil >= 0 && now < r.oldUntil && r.keys[phase] != nil:
		key = r.keys[phase]
	default:
		return nil, 0, "E_PHASE"
	}
	if ctr >= 1<<48 {
		return nil, 0, "E_COUNTER_LIMIT"
	}
	w := r.win[phase]
	if w == nil {
		w = &window{}
	}
	if e := w.check(ctr); e != "" {
		return nil, 0, e
	}
	a, _ := chacha20poly1305.New(key)
	pt, err := a.Open(nil, cat(make([]byte, 4), f[4:12]), f[12:], f[:12])
	if err != nil {
		return nil, 0, "E_TAG"
	}
	w.update(ctr)
	r.win[phase] = w
	if phase == r.cur+1 {
		r.keys[phase] = key
		delete(r.keys, phase-2)
		delete(r.win, phase-2)
		r.oldUntil = now + 2
		r.cur = phase
	}
	return pt, ftype, "OK"
}

// ---------------------------------------------------------------- anuncio de ruta v4
// Devuelve codigo (0 = aceptado; numero de regla R en otro caso), metrica y los (Signer, Cert_Hash) que faltan en la cache.
func verifyRoute(u, me, neigh, lsid []byte, myCost uint16, cache map[string][]byte, t *Trust, issuers [][]byte, mine *Cert) (int, uint16, [][2][]byte) {
	const bl = 184
	if len(u) < 44 || u[43] != 0 || u[42] < 1 || u[42] > 32 || len(u) != 44+bl*int(u[42]) {
		return 1, 0xFFFF, nil
	}
	if u16(u[40:42]) == 0 {
		return 2, 0xFFFF, nil
	}
	n := int(u[42])
	var missing [][2][]byte
	for i := 0; i < n; i++ {
		b := u[44+bl*i:]
		if cache[hx(b[88:120])] == nil {
			missing = append(missing, [2][]byte{b[:32], b[88:120]})
		}
	}
	if len(missing) > 0 {
		return 30, 0xFFFF, missing
	}
	sat := func(a, b uint16) uint16 {
		if a == 0xFFFF || b == 0xFFFF || uint32(a)+uint32(b) >= 0xFFFF {
			return 0xFFFF
		}
		return a + b
	}
	ph := make([]byte, 32)
	seen := map[string]bool{}
	var certs []*Cert
	var pNext []byte
	var pIn, pCum uint16
	for i := 0; i < n; i++ {
		blk := u[44+bl*i : 44+bl*(i+1)]
		b, sg := blk[:120], blk[120:]
		signer, nxt := b[:32], b[32:64]
		oc, ic, cum := u16(b[82:84]), u16(b[84:86]), u16(b[86:88])
		if i == 0 {
			if !bytes.Equal(signer, u[:32]) || oc != 0 || cum != 0 {
				return 3, 0xFFFF, nil
			}
		} else {
			if !bytes.Equal(signer, pNext) {
				return 4, 0xFFFF, nil
			}
			if oc < 1 {
				return 6, 0xFFFF, nil
			}
			m := pIn
			if oc > m {
				m = oc
			}
			if cum != sat(pCum, m) {
				return 7, 0xFFFF, nil
			}
		}
		if ic < 1 {
			return 6, 0xFFFF, nil
		}
		if seen[hx(signer)] || bytes.Equal(signer, me) {
			return 5, 0xFFFF, nil
		}
		seen[hx(signer)] = true
		raw := cache[hx(b[88:120])]
		c, v := t.validate(raw, issuers)
		if v != "OK" || !bytes.Equal(c.Subject, signer) {
			return 8, 0xFFFF, nil
		}
		si := cat(pad16("KKUET-ROUTE-v4"), u[:42], []byte{byte(i)}, ph, b)
		if !sigOK(c.PK, si, sg) {
			return 9, 0xFFFF, nil
		}
		ph = h256(pad16("KKUET-RBH-v4"), si, sg)
		certs = append(certs, c)
		pNext, pIn, pCum = nxt, ic, cum
	}
	last := u[44+bl*(n-1):]
	if !bytes.Equal(pNext, me) {
		return 10, 0xFFFF, nil
	}
	if !bytes.Equal(last[:32], neigh) {
		return 11, 0xFFFF, nil
	}
	if !bytes.Equal(last[64:80], lsid) {
		return 12, 0xFFFF, nil
	}
	certs = append(certs, mine)
	for i := 0; i+1 < len(certs); i++ {
		if l07(certs[i], certs[i+1]) != "OK" {
			return 22, 0xFFFF, nil
		}
	}
	m := pIn
	if myCost > m {
		m = myCost
	}
	return 0, sat(pCum, m), nil
}

// ---------------------------------------------------------------- modo vectors
func vectors(path string) {
	raw, _ := os.ReadFile(path)
	var in map[string]any
	json.Unmarshal(raw, &in)
	s := func(k string) []byte { return unhx(in[k].(string)) }
	out := map[string]any{}
	priv, _ := ecdh.X25519().NewPrivateKey(s("eph_i_priv"))
	pub, _ := ecdh.X25519().NewPublicKey(s("eph_r_pub"))
	dh, _ := priv.ECDH(pub)
	k := derive(s("hello_i"), s("hello_r"), dh)
	for n, v := range map[string][]byte{"TH": k.TH, "PRK": k.PRK, "k_enc_i2r": k.EncI2R, "k_enc_r2i": k.EncR2I, "k_conf": k.Conf, "k_tok_i2r": k.TokI2R,
		"k_tok_r2i": k.TokR2I, "k_ack_i2r": k.AckI2R, "k_ack_r2i": k.AckR2I, "LSID": k.LSID, "confirm_i": hm(k.Conf, []byte("I"), k.TH), "confirm_r": hm(k.Conf, []byte("R"), k.TH)} {
		out[n] = hx(v)
	}
	k1 := ratchet(k.EncI2R)
	out["k_enc_i2r_fase1"] = hx(k1)
	out["trama_fase0_ctr0"] = hx(seal(k.EncI2R, 0x10, 0, 0, []byte(in["pt0"].(string))))
	out["trama_fase1_ctr0"] = hx(seal(k1, 0x10, 1, 0, []byte(in["pt1"].(string))))
	t := &Trust{Roots: map[string]bool{}, Clock: &Clock{Rtc: int64(in["now"].(float64)), Mode: "UNSYNCED"}, Srls: map[string]*SRL{}, Cas: map[string][]byte{}}
	for _, r := range in["roots"].([]any) {
		t.Roots[r.(string)] = true
	}
	var chain [][]byte
	for _, c := range in["chain"].([]any) {
		chain = append(chain, unhx(c.(string)))
		if p, e := parseCert(unhx(c.(string))); e == "" {
			t.Cas[hx(p.Subject)] = p.PK
		}
	}
	srlRes := []string{}
	for _, x := range in["srls"].([]any) {
		srlRes = append(srlRes, t.loadSRL(unhx(x.(string))))
	}
	out["srls"] = srlRes
	res, hashes := []string{}, []string{}
	for _, c := range in["certs"].([]any) {
		_, v := t.validate(unhx(c.(string)), chain)
		res = append(res, v)
		hashes = append(hashes, hx(certHash(unhx(c.(string)))))
	}
	out["cert_valid"], out["cert_hash"] = res, hashes
	ed := []string{}
	for _, x := range in["ed"].([]any) {
		m := x.(map[string]any)
		ed = append(ed, strictVerify(unhx(m["pk"].(string)), unhx(m["msg"].(string)), unhx(m["sig"].(string))))
	}
	out["ed"] = ed
	ck, rc := s("ckpt"), s("receipt")
	out["checkpoint_id"] = hx(h256(pad16("KKUET-CKID-v1"), ck)[:16])
	out["receipt_ok"] = len(rc) == 237 && bytes.Equal(rc[:16], pad16("KKUET-WRCPT-v1")) && bytes.Equal(rc[16:48], ck[16:48]) && bytes.Equal(rc[80:156], ck[48:124]) &&
		bytes.Equal(rc[156:172], h256(pad16("KKUET-CKID-v1"), ck)[:16]) && rc[172] == 1 && sigOK(s("witness_pk"), rc[:173], rc[173:])
	// reloj: quorum y veredictos
	tm := in["time"].(map[string]any)
	c2 := &Clock{Rtc: int64(tm["rtc"].(float64)), Floor: int64(tm["floor"].(float64)), Mode: "UNSYNCED"}
	var vals []int64
	for _, v := range tm["vals"].([]any) {
		vals = append(vals, int64(v.(float64)))
	}
	tr := []string{c2.quorum(vals, int(tm["f"].(float64))), fmt.Sprint(c2.now()), fmt.Sprint(c2.Floor)}
	for _, ch := range tm["checks"].([]any) {
		p := ch.([]any)
		tr = append(tr, c2.check(uint64(p[0].(float64)), uint64(p[1].(float64))))
	}
	c2.advance(int64(tm["advance"].(float64)))
	tr = append(tr, c2.Mode, fmt.Sprint(c2.restricted()))
	out["time"] = tr
	// rutas v4
	rr := []string{}
	for _, x := range in["routes"].([]any) {
		m := x.(map[string]any)
		cache := map[string][]byte{}
		for _, c := range m["cache"].([]any) {
			cache[hx(certHash(unhx(c.(string))))] = unhx(c.(string))
		}
		mine, _ := parseCert(unhx(m["my_cert"].(string)))
		code, metric, miss := verifyRoute(unhx(m["wire"].(string)), mine.Subject, unhx(m["neigh"].(string)), unhx(m["lsid"].(string)), uint16(m["cost"].(float64)), cache, t, chain, mine)
		rr = append(rr, fmt.Sprintf("%d/%d/%d", code, metric, len(miss)))
	}
	out["routes"] = rr
	j, _ := json.Marshal(out)
	fmt.Println(string(j))
}

// ---------------------------------------------------------------- modo peer
type Config struct {
	Role, Seed, Mode   string
	Chain, Roots, Srls []string
	Rtc, Floor         int64
	Port               uint16
	Boot               uint64
	LocalCost          uint16
}

func readRec() []byte {
	l := make([]byte, 4)
	if _, err := io.ReadFull(os.Stdin, l); err != nil {
		return nil
	}
	b := make([]byte, binary.BigEndian.Uint32(l))
	if _, err := io.ReadFull(os.Stdin, b); err != nil {
		return nil
	}
	return b
}
func writeRec(b []byte) {
	l := make([]byte, 4)
	binary.BigEndian.PutUint32(l, uint32(len(b)))
	os.Stdout.Write(cat(l, b))
}
func pre(t byte, body []byte) []byte { return cat([]byte{t}, be16(uint16(len(body))), body) }
func unpre(r []byte, t byte) []byte {
	if len(r) < 3 || r[0] != t || int(u16(r[1:3])) != len(r)-3 {
		return nil
	}
	return r[3:]
}
func parseChain(b []byte) [][]byte { // N (1) || N x [len (2) || cert]; nil si esta mal formado o sobran bytes
	if len(b) < 1 {
		return nil
	}
	var pc [][]byte
	p := 1
	for i := 0; i < int(b[0]); i++ {
		if p+2 > len(b) {
			return nil
		}
		l := int(u16(b[p : p+2]))
		if p+2+l > len(b) {
			return nil
		}
		pc = append(pc, b[p+2:p+2+l])
		p += 2 + l
	}
	if p != len(b) {
		return nil
	}
	return pc
}

func peer(path string) {
	raw, _ := os.ReadFile(path)
	var cfg Config
	json.Unmarshal(raw, &cfg)
	sum := map[string]any{"impl": "go", "handshake": "no completado", "dh_ops": 0, "ventana_antirreplay_bits": winSize}
	defer func() { j, _ := json.Marshal(sum); fmt.Fprintln(os.Stderr, string(j)) }()
	fail := func(code string) { sum["handshake"] = code }
	sk := ed25519.NewKeyFromSeed(unhx(cfg.Seed))
	myID := sha3id(sk.Public().(ed25519.PublicKey))
	var chain [][]byte
	for _, c := range cfg.Chain {
		chain = append(chain, unhx(c))
	}
	clock := &Clock{Rtc: cfg.Rtc, Floor: cfg.Floor, Mode: "UNSYNCED"}
	if cfg.Mode == "SYNCED" {
		clock.Mode, clock.Est, clock.T0 = "SYNCED", cfg.Rtc, cfg.Rtc
	}
	t := &Trust{Roots: map[string]bool{}, Clock: clock, Srls: map[string]*SRL{}, Cas: map[string][]byte{}}
	for _, r := range cfg.Roots {
		t.Roots[r] = true
	}
	for _, c := range chain[1:] {
		if p, e := parseCert(c); e == "" {
			t.Cas[hx(p.Subject)] = p.PK
		}
	}
	for _, s := range cfg.Srls {
		t.loadSRL(unhx(s))
	}
	mine, _ := parseCert(chain[0])
	eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
	nonce := make([]byte, 16)
	rand.Read(nonce)
	mt := byte(1)
	if cfg.Role == "R" {
		mt = 2
	}
	hello := cat([]byte{mt, 4}, be16(cfg.Port), myID, be64(cfg.Boot), nonce, eph.PublicKey().Bytes(), certHash(chain[0]), make([]byte, 4))
	var peerHello []byte
	if cfg.Role == "I" {
		writeRec(pre(1, hello))
		peerHello = unpre(readRec(), 2)
	} else {
		peerHello = unpre(readRec(), 1)
	}
	want := byte(2)
	if cfg.Role == "R" {
		want = 1
	}
	if len(peerHello) != 128 || peerHello[0] != want || peerHello[1] != 4 || !bytes.Equal(peerHello[124:128], make([]byte, 4)) {
		fail("L04 K-HELLO")
		return
	}
	if (cfg.Role == "I") != (bytes.Compare(myID, peerHello[4:36]) < 0) {
		fail("L04 rol incorrecto para los Switch_ID")
		return
	}
	if !lists(mine, peerHello[4:36]) { // L00: antes de cualquier operacion costosa
		fail("L00 Switch_ID fuera de mi lista de vecinos")
		return
	}
	if cfg.Role == "R" {
		writeRec(pre(2, hello))
	}
	certRec := []byte{byte(len(chain))}
	for _, c := range chain {
		certRec = cat(certRec, be16(uint16(len(c))), c)
	}
	if cfg.Role == "I" {
		writeRec(pre(3, certRec))
	}
	pc := parseChain(unpre(readRec(), 3))
	if len(pc) == 0 {
		fail("L01 registro de certificados")
		return
	}
	issuers := append(append([][]byte{}, pc[1:]...), chain[1:]...)
	theirs, v := t.validate(pc[0], issuers)
	if v != "OK" {
		fail("certificado: " + v)
		return
	}
	if !bytes.Equal(certHash(pc[0]), peerHello[92:124]) {
		fail("L02 Cert_Hash")
		return
	}
	if !bytes.Equal(theirs.Subject, peerHello[4:36]) {
		fail("L03 Switch_ID")
		return
	}
	if e := l07(mine, theirs); e != "OK" {
		fail(e)
		return
	}
	if cfg.Role == "R" {
		writeRec(pre(3, certRec))
	}
	pub, err := ecdh.X25519().NewPublicKey(peerHello[60:92])
	if err != nil {
		fail("L08 efimera")
		return
	}
	dh, err := eph.ECDH(pub)
	sum["dh_ops"] = 1
	if err != nil {
		fail("L08 efimera")
		return
	}
	hi, hr := hello, peerHello
	if cfg.Role == "R" {
		hi, hr = peerHello, hello
	}
	k := derive(hi, hr, dh)
	myLab, peerLab, myC, peerC := "KKUET-LINK-AU-I", "KKUET-LINK-AU-R", "I", "R"
	txKey, rxKey := k.EncI2R, k.EncR2I
	if cfg.Role == "R" {
		myLab, peerLab, myC, peerC = peerLab, myLab, "R", "I"
		txKey, rxKey = rxKey, txKey
	}
	auth := ed25519.Sign(sk, cat(pad16(myLab), k.TH))
	if cfg.Role == "I" {
		writeRec(pre(4, auth))
	}
	peerAuth := unpre(readRec(), 4)
	if !sigOK(theirs.PK, cat(pad16(peerLab), k.TH), peerAuth) {
		fail("L05 firma AUTH")
		return
	}
	if cfg.Role == "R" {
		writeRec(pre(4, auth))
	}
	conf := hm(k.Conf, []byte(myC), k.TH)
	if cfg.Role == "I" {
		writeRec(pre(5, conf))
	}
	peerConf := unpre(readRec(), 5)
	if !hmac.Equal(peerConf, hm(k.Conf, []byte(peerC), k.TH)) {
		fail("L06 CONFIRM")
		return
	}
	if cfg.Role == "R" {
		writeRec(pre(5, conf))
	}
	sum["handshake"], sum["LSID"], sum["huella_claves"] = "OK", hx(k.LSID), hx(h256(k.EncI2R, k.EncR2I)[:8])
	rx := newRx(rxKey)
	txPhase, txCtr := 0, uint64(0)
	send := func(ft byte, pt []byte) {
		for txPhase < rx.cur {
			txKey = ratchet(txKey)
			txPhase++
			txCtr = 0
		}
		writeRec(seal(txKey, ft, byte(txPhase), txCtr, pt))
		txCtr++
	}
	events := []string{}
	started := clock.now()
	cache := map[string][]byte{hx(certHash(chain[0])): chain[0], hx(certHash(pc[0])): pc[0]}
	var pending []byte
	srlWait := 0
	finish := func() { sum["eventos"], sum["errores"], sum["aceptadas"], sum["fase_rx"], sum["avisos"] = events, rx.Errors, rx.Accepted, rx.cur, len(t.Warn) }
	defer finish()
	revalidate := func() bool {
		if _, v := t.validate(pc[0], issuers); v != "OK" {
			events = append(events, "sesion cerrada: "+v)
			return false
		}
		if clock.now()-started > 86400 {
			events = append(events, "sesion cerrada: vida maxima de sesion")
			return false
		}
		return true
	}
	tryRoute := func() {
		if pending == nil || srlWait > 0 {
			return
		}
		code, metric, miss := verifyRoute(pending, myID, theirs.Subject, k.LSID, cfg.LocalCost, cache, t, issuers, mine)
		if code == 30 && len(miss) > 0 {
			for _, m := range miss {
				send(0x11, cat([]byte{0x60}, m[0], m[1]))
			}
			return
		}
		pending = nil
		send(0x11, cat([]byte{0x41, byte(code)}, be16(metric)))
	}
	for {
		f := readRec()
		if f == nil {
			break
		}
		if len(f) == 9 && f[0] == 0xFE { // arnes de pruebas: adelantar el reloj y revalidar
			clock.advance(int64(u64(f[1:9])))
			if !revalidate() {
				return
			}
			continue
		}
		pt, ft, e := rx.rx(f, 0)
		if e != "OK" {
			rx.Errors[e]++
			continue
		}
		rx.Accepted++
		if ft == 0x10 {
			if clock.restricted() {
				rx.Errors["M03 sesion restringida"]++
				continue
			}
			send(0x10, cat([]byte("echo:"), pt))
			continue
		}
		if len(pt) < 1 {
			rx.Errors["M01 mensaje de control vacio"]++
			continue
		}
		switch pt[0] {
		case 0x20: // TIME_REQ
			if len(pt) != 17 {
				rx.Errors["M02 longitud"]++
				continue
			}
			b := cat(pad16("KKUET-TIME-v1"), myID, theirs.Subject, pt[1:17], be64(uint64(clock.now())))
			send(0x11, cat([]byte{0x21}, b, ed25519.Sign(sk, b)))
		case 0x31: // SRL_REQ
			if s := t.Srls[hx(pt[1:])]; len(pt) == 33 && s != nil {
				send(0x11, cat([]byte{0x32}, s.Raw))
			}
		case 0x32: // SRL_DATA
			r := t.loadSRL(pt[1:])
			events = append(events, "SRL: "+r)
			if srlWait > 0 {
				srlWait--
			}
			if r == "OK" {
				if !revalidate() {
					return
				}
				s := t.Srls[hx(pt[9:41])]
				send(0x11, cat([]byte{0x30}, s.Issuer, be64(s.Number)))
			}
			tryRoute()
		case 0x40: // ROUTE_UPDATE v4
			if clock.restricted() {
				rx.Errors["M03 sesion restringida"]++
				continue
			}
			pending = append([]byte{}, pt[1:]...)
			tryRoute()
		case 0x61: // CERT_BUNDLE: cadena || K (1) || K x [Issuer (32) || SRL_Number (8)]
			body := pt[1:]
			if len(body) < 1 {
				rx.Errors["M02 longitud"]++
				continue
			}
			p := 1
			var got [][]byte
			bad := false
			for i := 0; i < int(body[0]); i++ {
				if p+2 > len(body) || p+2+int(u16(body[p:p+2])) > len(body) {
					bad = true
					break
				}
				l := int(u16(body[p : p+2]))
				got = append(got, body[p+2:p+2+l])
				p += 2 + l
			}
			if bad || p >= len(body) || len(body) != p+1+40*int(body[p]) {
				rx.Errors["M02 longitud"]++
				continue
			}
			if len(got) == 0 { // el vecino no tiene el certificado: la ruta se rechaza, nunca se acepta a medias
				if pending != nil {
					pending = nil
					send(0x11, []byte{0x41, 30, 0xFF, 0xFF})
				}
				continue
			}
			code := byte(0)
			if _, e := parseCert(got[0]); e != "" {
				code = 1
			} else {
				cache[hx(certHash(got[0]))] = got[0]
			}
			send(0x11, cat([]byte{0x62}, certHash(got[0]), []byte{code}))
			for i := 0; i < int(body[p]); i++ {
				ref := body[p+1+40*i : p+41+40*i]
				if s := t.Srls[hx(ref[:32])]; s == nil || s.Number < u64(ref[32:40]) {
					srlWait++
					send(0x11, cat([]byte{0x31}, ref[:32]))
				}
			}
			tryRoute()
		default:
			rx.Errors["M01 tipo de mensaje desconocido"]++
		}
	}
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "vectors" {
		vectors(os.Args[2])
	} else if len(os.Args) == 3 && os.Args[1] == "peer" {
		peer(os.Args[2])
	} else {
		fmt.Fprintln(os.Stderr, "uso: kkuetpeer vectors|peer <fichero.json>")
		os.Exit(2)
	}
}
