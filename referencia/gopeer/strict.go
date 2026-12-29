// strict.go - Ed25519 estricta (reglas V1..V5 de KKUET), validacion de claves y modelo de reloj R6.1.
// Aritmetica de curva con math/big: lenta y NO de tiempo constante. Sirve para fijar el comportamiento, no para produccion.
package main

import (
	"bytes"
	"crypto/sha512"
	"math/big"
	"sort"
)

var (
	fp, _   = new(big.Int).SetString("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed", 16)
	lq, _   = new(big.Int).SetString("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed", 16)
	fd      = func() *big.Int { d := new(big.Int).ModInverse(big.NewInt(121666), fp); d.Mul(d, big.NewInt(-121665)); return d.Mod(d, fp) }()
	sqrtm1  = new(big.Int).Exp(big.NewInt(2), new(big.Int).Div(new(big.Int).Sub(fp, big.NewInt(1)), big.NewInt(4)), fp)
	identPt = pt{big.NewInt(0), big.NewInt(1), big.NewInt(1), big.NewInt(0)}
	basePt  = func() pt {
		y := new(big.Int).Mul(big.NewInt(4), new(big.Int).ModInverse(big.NewInt(5), fp))
		y.Mod(y, fp)
		x := recoverX(y, 0)
		return pt{x, y, big.NewInt(1), mm(x, y)}
	}()
)

type pt struct{ x, y, z, t *big.Int }

func mm(a, b *big.Int) *big.Int { r := new(big.Int).Mul(a, b); return r.Mod(r, fp) }
func ms(a, b *big.Int) *big.Int { r := new(big.Int).Sub(a, b); return r.Mod(r, fp) }
func ma(a, b *big.Int) *big.Int { r := new(big.Int).Add(a, b); return r.Mod(r, fp) }
func padd(p, q pt) pt {
	a := mm(ms(p.y, p.x), ms(q.y, q.x))
	b := mm(ma(p.y, p.x), ma(q.y, q.x))
	c := mm(mm(mm(big.NewInt(2), p.t), q.t), fd)
	d := mm(mm(big.NewInt(2), p.z), q.z)
	e, f, g, h := ms(b, a), ms(d, c), ma(d, c), ma(b, a)
	return pt{mm(e, f), mm(g, h), mm(f, g), mm(e, h)}
}
func pmul(s *big.Int, p pt) pt {
	q := identPt
	for i := 0; i < s.BitLen(); i++ {
		if s.Bit(i) == 1 {
			q = padd(q, p)
		}
		p = padd(p, p)
	}
	return q
}
func peq(p, q pt) bool {
	return ms(mm(p.x, q.z), mm(q.x, p.z)).Sign() == 0 && ms(mm(p.y, q.z), mm(q.y, p.z)).Sign() == 0
}
func pneg(p pt) pt { return pt{ms(big.NewInt(0), p.x), p.y, p.z, ms(big.NewInt(0), p.t)} }
func recoverX(y *big.Int, sign uint) *big.Int {
	y2 := mm(y, y)
	x2 := mm(ms(y2, big.NewInt(1)), new(big.Int).ModInverse(ma(mm(fd, y2), big.NewInt(1)), fp))
	if x2.Sign() == 0 {
		if sign == 1 {
			return nil
		}
		return big.NewInt(0)
	}
	x := new(big.Int).Exp(x2, new(big.Int).Div(new(big.Int).Add(fp, big.NewInt(3)), big.NewInt(8)), fp)
	if ms(mm(x, x), x2).Sign() != 0 {
		x = mm(x, sqrtm1)
	}
	if ms(mm(x, x), x2).Sign() != 0 {
		return nil
	}
	if x.Bit(0) != sign {
		x = ms(fp, x)
	}
	return x
}
func le(b []byte) *big.Int {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(r)
}
func decStrict(b []byte) *pt {
	if len(b) != 32 {
		return nil
	}
	y := le(b)
	sign := y.Bit(255)
	y.SetBit(y, 255, 0)
	if y.Cmp(fp) >= 0 {
		return nil
	}
	x := recoverX(y, sign)
	if x == nil {
		return nil
	}
	return &pt{x, y, big.NewInt(1), mm(x, y)}
}
func encPt(p pt) []byte {
	zi := new(big.Int).ModInverse(p.z, fp)
	x, y := mm(p.x, zi), mm(p.y, zi)
	if x.Bit(0) == 1 {
		y.SetBit(y, 255, 1)
	}
	be := y.FillBytes(make([]byte, 32))
	for i := 0; i < 16; i++ {
		be[i], be[31-i] = be[31-i], be[i]
	}
	return be
}

var keyCache = map[string]string{}

func keyCheck(pk []byte) string { // "" si la clave es admisible
	if v, ok := keyCache[string(pk)]; ok {
		return v
	}
	r := ""
	a := decStrict(pk)
	switch {
	case a == nil:
		r = "V3 A: codificacion invalida o no canonica"
	case peq(pmul(big.NewInt(8), *a), identPt):
		r = "V3 A: orden pequeno"
	case !peq(pmul(lq, *a), identPt):
		r = "V3 A: componente de torsion"
	}
	keyCache[string(pk)] = r
	return r
}
func strictVerify(pk, msg, sig []byte) string {
	if len(pk) != 32 || len(sig) != 64 {
		return "V1 longitud"
	}
	s := le(sig[32:])
	if s.Cmp(lq) >= 0 {
		return "V2 S >= L"
	}
	if e := keyCheck(pk); e != "" {
		return e
	}
	a := decStrict(pk)
	r := decStrict(sig[:32])
	if r == nil {
		return "V4 R: codificacion invalida o no canonica"
	}
	if peq(pmul(big.NewInt(8), *r), identPt) {
		return "V4 R: orden pequeno"
	}
	h := sha512.Sum512(cat(sig[:32], pk, msg))
	k := new(big.Int).Mod(le(h[:]), lq)
	if !bytes.Equal(encPt(padd(pmul(s, basePt), pneg(pmul(k, *a)))), sig[:32]) {
		return "V5 ecuacion (sin cofactor)"
	}
	return "OK"
}
func sigOK(pk, msg, sig []byte) bool { return strictVerify(pk, msg, sig) == "OK" }

// ---------------------------------------------------------------- reloj R6.1
const (
	skew         = 300
	tSyncMax     = 86400
	tHoldoverMax = 259200
	tBootSync    = 600
	floorMargin  = 300
	srlGrace     = 86400
)

type Clock struct {
	Rtc, Floor, Est, T0, SrlTime, Up int64
	Mode                             string
}

func max64(v ...int64) int64 {
	m := v[0]
	for _, x := range v {
		if x > m {
			m = x
		}
	}
	return m
}
func (c *Clock) now() int64 {
	if c.Mode == "UNSYNCED" {
		return max64(c.Rtc, c.Floor, c.SrlTime)
	}
	return max64(c.Est, c.Floor, c.SrlTime)
}
func (c *Clock) advance(dt int64) {
	c.Rtc += dt
	c.Up += dt
	if c.Mode != "UNSYNCED" {
		c.Est += dt
		age := c.Est - c.T0
		if c.Mode == "SYNCED" && age > tSyncMax {
			c.Mode = "HOLDOVER"
		}
		if c.Mode == "HOLDOVER" && age > tHoldoverMax {
			c.Mode = "EXPIRED"
		}
	}
}
func (c *Clock) quorum(vals []int64, f int) string {
	if len(vals) < 2*f+1 {
		return "insuficiente"
	}
	sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })
	v := vals[f]
	c.Est = max64(v, c.Floor)
	c.T0 = c.Est
	c.Mode = "SYNCED"
	c.Floor = max64(c.Floor, v-floorMargin)
	return "SYNCED"
}
func (c *Clock) check(nb, na uint64) string {
	if max64(c.Floor, c.SrlTime) > int64(na) {
		return "C17 caducado (cota inferior)"
	}
	k := int64(skew)
	if c.Mode == "UNSYNCED" {
		k = 0
	}
	if c.now()-k > int64(na) {
		return "C17 caducado"
	}
	if c.now()+k < int64(nb) {
		return "C16 aun no valido"
	}
	return ""
}
func (c *Clock) restricted() bool {
	return c.Mode == "EXPIRED" || (c.Mode == "UNSYNCED" && c.Up > tBootSync)
}
