# KKUET 3.3.3 — Soluciones técnicas a C1, C2, R1 y R2

29 dic 2026

Este documento especifica las correcciones de C1, C2, R1 y R2 sobre KKUET 3.3.3. No es una nueva versión del protocolo y no toca ningún otro hallazgo de la auditoría.

## Alcance y estado de las pruebas

Todos los vectores de este documento salen de un único script, `kkuet_vectors.py`, ejecutado el 29-12-2026 con Python 3.13 y `cryptography` 50.0.1. El script y su salida `kkuet_vectors.json` se entregan junto al documento.

| Elemento | Qué se ejecutó | Qué no se ejecutó |
| --- | --- | --- |
| C1 Noise IK | Implementación propia del handshake, contrastada con la biblioteca `noiseprotocol`: mensajes, `h` y las dos claves de `Split()` coinciden byte a byte | Contraste con una implementación en otro lenguaje. Ambas usan las mismas primitivas de `cryptography` |
| C1 extensión K-EXPORT | Una sola implementación (la propia) | Contraste independiente |
| C2 cadena de rutas | Generación y verificación con Ed25519 real, 14 casos positivos y negativos | Segunda implementación. Vectores negativos de Ed25519 no canónico |
| R1/R2 coste | Función de coste sobre 10 casos límite | Ninguna medición física. Los umbrales son provisionales |

Nada de lo anterior equivale a una implementación probada: son vectores de referencia de una especificación.

Convenciones: enteros en big-endian salvo donde Noise fija little-endian. `||` es concatenación. `sat(a,b)` vale 0xFFFF si algún operando es 0xFFFF o si a+b ≥ 0xFFFF, y a+b en otro caso. Supuesto no confirmado: `Target_Epoch_ID` es un entero de 64 bits; si 3.3.3 usa otro ancho, cambian los desplazamientos de C2.

## C1 — Derivación de claves E2E con Noise IK

Las claves de transporte E2E son exactamente las dos claves que devuelve `Split()`. El handshake hash `h` no entra como material de clave en ninguna derivación.

### Los tres objetos

| Objeto | ¿Secreto? | Uso permitido en KKUET |
| --- | --- | --- |
| `ck` (chaining key) | Sí | Única entrada de `Split()`. Se borra inmediatamente después |
| `k_i2r`, `k_r2i` (salida de `Split()`) | Sí | Claves de transporte, una por dirección |
| `h` (handshake hash) | No. Es un hash de nombre, prólogo, claves públicas y cifrados: lo calcula cualquier observador que conozca la estática pública del respondedor | Identificador de sesión y channel binding (Noise §11.2). Nunca como IKM ni como clave |

### Parámetros

- Protocolo: `Noise_IK_25519_ChaChaPoly_SHA256`, sin modificadores.
- Prólogo: los 12 bytes ASCII `KKUET-E2E-v1`. Un cambio de versión cambia el prólogo y hace fallar el handshake.
- Patrón IK: premensaje `<- s`; mensaje 1 `-> e, es, s, ss`; mensaje 2 `<- e, ee, se`.
- Los payloads de ambos mensajes transportan el certificado KKUET y el identificador de sesión de recepción. Su formato queda fuera de este documento; los vectores usan payloads vacíos.

### Orden de operaciones

```
# Funciones de Noise Rev. 34 §4-5, sin cambios
HKDF(ck, ikm, n): t = HMAC(ck, ikm); o1 = HMAC(t, 0x01); o2 = HMAC(t, o1||0x02); o3 = HMAC(t, o2||0x03)
MixHash(d):  h = SHA256(h || d)
MixKey(ikm): (ck, k) = HKDF(ck, ikm, 2); n = 0
EncryptAndHash(p): c = (k vacío) ? p : ChaChaPoly(k, nonce = 00000000 || LE64(n++), ad = h, p); MixHash(c)

# Inicialización (ambos extremos)
h = "Noise_IK_25519_ChaChaPoly_SHA256"     # 32 bytes exactos, no se hashea
ck = h
MixHash("KKUET-E2E-v1")
MixHash(rs_pub)                             # premensaje: estática X25519 del respondedor

# Mensaje 1 (iniciador)
MixHash(e_pub)
MixKey(DH(e, rs))                           # es
c_s = EncryptAndHash(s_pub)                 # 48 bytes
MixKey(DH(s, rs))                           # ss
c_p1 = EncryptAndHash(payload1)
msg1 = e_pub || c_s || c_p1

# Mensaje 2 (respondedor, tras procesar msg1 de forma simétrica)
MixHash(e_pub)
MixKey(DH(e, re))                           # ee
MixKey(DH(e, rs_iniciador))                 # se
c_p2 = EncryptAndHash(payload2)
msg2 = e_pub || c_p2

# Split() — Noise §5.2
(k_i2r, k_r2i) = HKDF(ck, cadena_vacía, 2)
borrar ck, k, claves efímeras privadas
conservar h solo como Session_Binding (no secreto)
```

Reglas obligatorias: abortar si cualquier DH devuelve 32 bytes a cero; abortar sin responder si falla un descifrado; el respondedor no considera la sesión confirmada hasta recibir un primer datagrama válido bajo `k_i2r`, porque el mensaje 1 es repetible.

### Transporte datagrama

| Desplazamiento | Longitud | Campo |
| --- | --- | --- |
| 0 | 4 | `Receiver_Session_ID` (elegido por el receptor) |
| 4 | 8 | `Counter` (uint64 big-endian) |
| 12 | L+16 | ChaCha20-Poly1305(clave de dirección, nonce = `00000000` ‖ LE64(Counter), AD vacío, datos) |

- El contador explícito es el mecanismo de Noise §11.4. El AD vacío es el de los mensajes de transporte de Noise; el contador queda autenticado porque es el nonce.
- `Counter` empieza en 0 y nunca se repite bajo una clave. El valor 2⁶⁴−1 está prohibido (reservado por Noise).
- Anti-replay: ventana deslizante de 2048 posiciones (valor provisional), actualizada solo después de verificar el tag.
- Renovación: handshake nuevo antes de 2⁶⁰ datagramas o del límite temporal que fije KKUET. No se usa `Rekey()` (§11.3).

### Extensión KKUET opcional: K-EXPORT

Noise Rev. 34 no define un exportador de secretos. Si KKUET necesita claves adicionales, esta es una extensión propia:

```
(k_i2r, k_r2i, EMS) = HKDF(ck, cadena_vacía, 3)     # las dos primeras salidas son idénticas a Split()
clave(label) = HMAC-SHA256(EMS, "KKUET-EXPORT-v1" || 0x00 || label || h || 0x01)   # HKDF-Expand, 32 bytes
```

Aquí `h` es contexto público dentro de `info`; el secreto es `EMS`. Si no hay una necesidad concreta, se omite: menos superficie.

### Vectores (ejecutados)

```
s_i priv = 000102…1f   e_i priv = 202122…3f   s_r priv = 404142…5f   e_r priv = 606162…7f   (32 bytes consecutivos)
s_i pub  = 8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f
e_i pub  = 358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254
s_r pub  = 79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a
e_r pub  = 675dd574ed7789310b3d2e7681f3790b466c773b1521fecf36577958371ea52f
msg1 (96) = 358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254
            7e9232488899909b08d1fa72a80e3d522f7bf021397325c4e2fb1e9593dd7da1baebdd959fca32328401a39277bbf70d
            23d1e8016b5686695f1f241f0373436f
msg2 (48) = 675dd574ed7789310b3d2e7681f3790b466c773b1521fecf36577958371ea52f00d2653f21bb6dde09eed5b4984bb717
h     = 47843b049aaeb868d357204524c43e16070690a09fd03a31cddee3ed4abb1da0
ck    = b8d4266e55e1004345bdcf7444572b01e84d72b4c9671593cceebad2a209025a
k_i2r = c1cbb8402738c6866b9d0c89129a00c7fc69e9bd24e8425cc858e2bd04998cb1
k_r2i = 9481efba48adbb979eca192f382aec02e21c625568149ec9d6d9438326a8710a
EMS (extensión) = 8268b816cee8051b211f971fdd8ca6c347c7d64db0827c4803923b51b25fbbc1
datagrama i→r, Session_ID 0x11223344, Counter 0, datos ASCII "KKUET datagram 0":
  112233440000000000000000ec5de2edfb40ae9cd04ad6e7c7258d627d7fa3d28b58aec04a3cb7694aeb50be
```

Casos negativos ejecutados: descifrar con el contador alterado se rechaza; descifrar con la clave de la dirección contraria se rechaza; la clave que resultaría de derivar desde `h` no coincide con `k_i2r`.

## C2 — Cadena de firmas de rutas

Cada bloque firma el destino, la época, el número de secuencia, su posición, el hash del bloque anterior y el identificador del siguiente firmante. Un bloque solo puede ser extendido por el nodo al que va dirigido.

Consecuencia de diseño: un nodo firma un bloque distinto para cada vecino. No hay actualizaciones multidifusión firmadas una sola vez.

### Formato en el cable: K-ROUTE-UPDATE

Cabecera, 44 bytes, una por anuncio:

| Desplazamiento | Longitud | Campo |
| --- | --- | --- |
| 0 | 32 | `Target_Switch_ID` |
| 32 | 8 | `Target_Epoch_ID` (uint64) |
| 40 | 2 | `Route_SeqNo` (uint16, 1..65535; 0 se rechaza) |
| 42 | 1 | `Block_Count` (1..32) |
| 43 | 1 | `Flags` (debe ser 0) |

Bloque i, 134 bytes, `Block_Count` veces. El bloque 0 es el del origen:

| Desplazamiento | Longitud | Campo |
| --- | --- | --- |
| 0 | 32 | `Signer_Switch_ID` |
| 32 | 32 | `Next_Switch_ID`: el único nodo autorizado a extender o consumir este bloque |
| 64 | 2 | `Out_Cost`: coste del enlace Signer → firmante anterior, según Signer. 0 en el bloque 0 |
| 66 | 2 | `In_Cost`: coste del enlace Next → Signer, según Signer |
| 68 | 2 | `Cumulative_Metric`: métrica de Signer hasta el destino. 0 en el bloque 0 |
| 70 | 64 | `Signature` Ed25519 |

Longitud total exacta: 44 + 134 × `Block_Count`. `Prev_Block_Hash` no viaja: el verificador lo recalcula, así no puede ser incoherente con el contenido.

### Bytes firmados

```
DST_SIG  = "KKUET-ROUTE-v1" || 0x00 0x00        (16 bytes)
DST_HASH = "KKUET-RBH-v1" || 0x00 0x00 0x00 0x00  (16 bytes)

SigInput_i (161 bytes) =
    DST_SIG (16) || Target_Switch_ID (32) || Target_Epoch_ID (8) || Route_SeqNo (2) || Block_Index i (1)
    || Prev_Block_Hash_i (32)
    || Signer (32) || Next (32) || Out_Cost (2) || In_Cost (2) || Cumulative_Metric (2)

Prev_Block_Hash_0 = 32 bytes a cero
Prev_Block_Hash_i = SHA-256( DST_HASH || SigInput_{i-1} || Signature_{i-1} )
Signature_i       = Ed25519.Sign( SK_ID del Signer, SigInput_i )      # Ed25519 puro, RFC 8032

Cumulative_Metric_i = sat( Cumulative_Metric_{i-1}, max( In_Cost_{i-1}, Out_Cost_i ) )     para i ≥ 1
```

### Verificación en el receptor R, que recibe de su vecino P

P es la identidad autenticada por el handshake de enlace. Cualquier fallo descarta el anuncio completo.

1. R1: longitud exacta, `Flags` = 0, `Block_Count` entre 1 y 32.
2. R2: `Route_SeqNo` ≠ 0.
3. R3: bloque 0 con `Signer` = `Target_Switch_ID`, `Out_Cost` = 0 y `Cumulative_Metric` = 0.
4. R4: para i ≥ 1, `Signer_i` = `Next_{i-1}`.
5. R5: ningún `Signer` repetido y ninguno igual a R.
6. R6: `In_Cost` en 1..0xFFFF; `Out_Cost` en 1..0xFFFF para i ≥ 1.
7. R7: `Cumulative_Metric_i` coincide con la fórmula.
8. R8: R dispone de un certificado válido y no revocado de cada `Signer`, con SHA3-256(PK\_ID) = `Signer`.
9. R9: todas las firmas verifican con comprobación estricta: S < L, codificaciones canónicas, rechazo de claves y puntos R de orden pequeño, ecuación sin cofactor.
10. R10: `Next` del último bloque = R.
11. R11: `Signer` del último bloque = P.
12. Métrica de la ruta en R = sat( `Cumulative_Metric` último, max( `In_Cost` último, coste local de R hacia P ) ). Después se aplican las reglas de factibilidad de 3.3.3, sin cambios.

Retracción: el nodo que pierde su siguiente salto reenvía la cadena guardada con su propio bloque y `Out_Cost` = 0xFFFF. El acumulado queda en 0xFFFF y el formato no cambia.

### Qué impide cada ataque

| Ataque | Regla que lo detiene |
| --- | --- |
| Truncado: M corta la cadena en el bloque j y añade el suyo | R4. El bloque j nombra a otro `Next`; solo ese nodo puede seguir |
| Reenvío del anuncio a otro destinatario | R10 |
| Retransmisión por un nodo que no es el último firmante | R11 |
| Recombinación de bloques de dos anuncios | `Prev_Block_Hash` y el contexto dentro de cada firma (R9) |
| Reutilización en otro destino, época o secuencia | Destino, época, secuencia e índice van en `SigInput` (R9) |
| Reutilización de la firma en otro protocolo | `DST_SIG` |
| Ciclo | R5 |
| Rebaja unilateral del coste | max( `In_Cost`, `Out_Cost` ): hacen falta los dos extremos del enlace |

### Ejemplo A, B, C (ejecutado)

A es el destino y origen. Época 7, `Route_SeqNo` 0x0102. Claves privadas Ed25519: 32 bytes 0xA1 (A), 0xB2 (B), 0xC3 (C).

```
Switch_ID A = c2d2a86c4e59dff1707fb5eb50aa1d96c40912180e99c81759510851ffe4e922
Switch_ID B = c8e0c7e51c5edc1fcb15cf9bebf85b10cced5fef695669a9d9a2128eac2e8cf3
Switch_ID C = 07ec28be16a811a6fd6ca5b4ed121ecd1e3a1fa5ae92be94d794f67188fe6fe2

Bloque 0 — A firma para B: Out_Cost 0, In_Cost 200 (coste B→A según A), Cumulative 0
SigInput_0 = 4b4b5545542d524f5554452d76310000
             c2d2a86c4e59dff1707fb5eb50aa1d96c40912180e99c81759510851ffe4e922
             0000000000000007 0102 00
             0000000000000000000000000000000000000000000000000000000000000000
             c2d2a86c4e59dff1707fb5eb50aa1d96c40912180e99c81759510851ffe4e922
             c8e0c7e51c5edc1fcb15cf9bebf85b10cced5fef695669a9d9a2128eac2e8cf3
             0000 00c8 0000
Signature_0 = fe5b5ec89d0e22d7c4a8234092ec2a1aab1db59b87b3bfbe4c78aa6e9f285fc6
              aaebf02567beb1d982bb58069dba330af6915db3b3082f3f224f06dbec13e904

Bloque 1 — B firma para C: Out_Cost 200 (coste B→A según B), In_Cost 400 (coste C→B según B), Cumulative 200
Prev_Block_Hash_1 = a25af23754e1652ba0e20a51ce977d0c1140cf48fb611380b8b6869f4dda353d
SigInput_1 = 4b4b5545542d524f5554452d76310000
             c2d2a86c4e59dff1707fb5eb50aa1d96c40912180e99c81759510851ffe4e922
             0000000000000007 0102 01
             a25af23754e1652ba0e20a51ce977d0c1140cf48fb611380b8b6869f4dda353d
             c8e0c7e51c5edc1fcb15cf9bebf85b10cced5fef695669a9d9a2128eac2e8cf3
             07ec28be16a811a6fd6ca5b4ed121ecd1e3a1fa5ae92be94d794f67188fe6fe2
             00c8 0190 00c8
Signature_1 = 625f852edbddb2fc19e71318ae7166de2d0bb776f760f9a6aa26ffb0a842d04c
              ec0c002aa78829fcd91a760590b924614662d36d3a70bf5db390186ec8f1a40b

Anuncio A→B: 178 bytes. Anuncio B→C: 312 bytes. Ambos completos en kkuet_vectors.json.
C, con coste local C→B = 401, obtiene métrica 200 + max(400, 401) = 601.
```

Resultados de las 14 pruebas ejecutadas:

| Caso | Resultado |
| --- | --- |
| B verifica el anuncio de A | Aceptado, métrica 200 |
| C verifica el anuncio de B | Aceptado, métrica 601 |
| M trunca tras el bloque 0 y añade su bloque | Rechazado por R4 |
| M recibe el anuncio dirigido a C | Rechazado por R10 |
| C recibe de M la cadena firmada por B | Rechazado por R11 |
| Bloque 1 de la secuencia 0x0103 sobre bloque 0 de la 0x0102 | Rechazado por R9 |
| Época cambiada en la cabecera | Rechazado por R9 |
| B declara `Out_Cost` = 1 cuando A declaró 200 | Aceptado, pero la métrica sigue en 601 |
| B firma un acumulado incoherente | Rechazado por R7 |
| Un bit alterado en `In_Cost` del bloque 0 | Rechazado por R9 |
| Cadena que ya contiene al receptor | Rechazado por R5 |
| Retracción con `Out_Cost` = 0xFFFF | Aceptado, métrica 65535 (infinita) |
| Saturación 65534 + 10 | Aceptado, métrica 65535 |
| Anuncio con un byte de menos | Rechazado por R1 |

## R1 y R2 — Medición bilateral y coste por dirección

El coste de un enlace se define por dirección, lo calculan los dos extremos por separado y la red usa el mayor de los dos valores. Ningún nodo puede rebajar por sí solo el coste de un enlace.

### Quién mide qué, para la dirección X → Y

| Magnitud | Extremo que la mide | Cómo |
| --- | --- | --- |
| Fibras en transmisión | X (emisor) | Mapa de bits `TX_Enabled`: láseres habilitados |
| Fibras en recepción | Y (receptor) | Mapa de bits `RX_Locked`: señal y alineamiento adquiridos |
| Errores | Y (receptor) | Contadores FEC por fibra: codewords incorregibles y símbolos corregidos |
| Capacidad | Ambos | Número de fibras útiles. La fórmula supone la misma velocidad nominal en todas las fibras |
| Latencia | Cada extremo, la suya | Intercambio de cuatro marcas de tiempo |

Fibras útiles X → Y = `TX_Enabled` de X ∩ `RX_Locked` de Y ∩ ¬`RX_Degraded` de Y. N es el número de bits a 1.

Latencia: X envía una sonda en t1, Y la recibe en t2 y responde en t3, X recibe en t4. RTT = (t4 − t1) − (t3 − t2). Las marcas se toman en la MAC. `RTT_us` es el mínimo de las últimas 8 muestras, lo que descarta el retardo de cola.

Errores, con valores provisionales que hay que calibrar con hardware:

- Una fibra con algún codeword incorregible en una ventana de 10 s se marca en `RX_Degraded` y deja de contar. Vuelve tras 30 s sin incorregibles.
- `RX_Penalty` depende de la peor fibra útil, por su proporción de símbolos corregidos: menos de 10⁻⁵ → 0; entre 10⁻⁵ y 10⁻⁴ → 50; 10⁻⁴ o más → 200.

### Intercambio: K-LINK-REPORT

Cada extremo lo envía cada segundo y de inmediato cuando cambia un mapa de bits. Viaja dentro del cifrado por salto, que ya lo autentica frente al vecino. No lleva firma propia: los terceros nunca lo ven, solo ven `In_Cost` y `Out_Cost` firmados en los bloques de ruta.

| Desplazamiento | Longitud | Campo |
| --- | --- | --- |
| 0 | 4 | `Report_Seq` (uint32, creciente) |
| 4 | 4 | `Echo_Peer_Seq`: último informe recibido del vecino |
| 8 | 8 | `TX_Enabled` (bit i = fibra i) |
| 16 | 8 | `RX_Locked` |
| 24 | 8 | `RX_Degraded` |
| 32 | 2 | `RX_Penalty` |
| 34 | 2 | Reservado, 0 |
| 36 | 4 | `RTT_us` medido por el emisor del informe |

Si no llega un informe válido en 3 s, los mapas del vecino se consideran a cero.

### Coste

```
coste(X→Y) = 0xFFFF                                   si N(X→Y) = 0  o  N(Y→X) = 0
           = min(65534, floor(800 / N(X→Y)) + floor(RTT_us / 1000) + RX_Penalty de Y)   en otro caso

Vista de X (emisor):   TX_Enabled propio, RX_Locked / RX_Degraded / RX_Penalty del último informe de Y, RTT_us propio
Vista de Y (receptor): TX_Enabled del último informe de X, RX_* propios, RX_Penalty propio, RTT_us propio

Coste efectivo(X→Y) = max( vista de X, vista de Y )
```

Dirección que aplica a una ruta: si X aprende de Y una ruta hacia el destino T, el tráfico circula X → Y, y el coste del salto es coste(X→Y).

Relación con los bloques de C2: Y publica su vista como `In_Cost` en el bloque que firma para X; X publica la suya como `Out_Cost` en su propio bloque. El verificador aplica el máximo.

### Reglas para asimetría y cambios dinámicos

- coste(X→Y) y coste(Y→X) son independientes y pueden diferir.
- Un enlace con una dirección sin fibras útiles es inservible en ambas: el plano de control necesita los dos sentidos.
- Un empeoramiento del coste se aplica y se anuncia de inmediato.
- Una mejora solo se aplica tras 30 s de estabilidad (provisional), y como máximo una vez cada 30 s por enlace.
- Un cambio de coste obliga a volver a firmar los bloques afectados con el mismo `Route_SeqNo`.

### Qué puede y qué no puede falsear un extremo

| Mentira | Efecto |
| --- | --- |
| X declara más fibras TX de las reales | Ninguno: Y solo cuenta las que tiene bloqueadas |
| X declara `Out_Cost` bajo | Ninguno: prevalece el `In_Cost` de Y |
| Y declara `In_Cost` bajo | Ninguno: prevalece el `Out_Cost` de X |
| Y oculta errores de recepción (`RX_Degraded`, `RX_Penalty`) | Funciona: X no puede observar los errores de Y. El coste queda rebajado como mucho en la penalización y las fibras degradadas |
| Cualquiera declara un coste alto o infinito | Funciona: un nodo siempre puede encarecer o retirar sus propios enlaces |
| X e Y se confabulan | Funciona: dos nodos adyacentes pueden declarar cualquier coste entre ellos |

### Casos límite ejecutados

| Caso | Coste |
| --- | --- |
| 8 fibras útiles, RTT 40 µs, sin penalización | 100 |
| 8 TX, 6 RX bloqueadas | 133 |
| 8 TX, 8 RX, 2 degradadas | 133 |
| El emisor declara 8 TX y el receptor solo ve 1 | 800 |
| 0 fibras útiles | 65535 |
| 3 fibras, RTT 999 µs | 266 |
| 1 fibra, RTT 1000 µs, penalización 200 | 1001 |
| 1 fibra, RTT 70 s | 65534 (saturado) |
| 64 fibras, RTT 0 | 12 |
| 8 fibras útiles, dirección contraria sin fibras | 65535 |
| Vistas 1 y 100 | Efectivo 100 |
| Vistas 100 y 65535 | Efectivo 65535 |

## Validación

Las tres soluciones eliminan el fallo crítico que las motivó, pero ninguna queda cerrada: cada una deja riesgos residuales y decisiones abiertas que se listan aquí.

### Qué elimina cada solución

| Solución | Problema eliminado |
| --- | --- |
| C1 | Las claves E2E ya no se derivan de un valor público. Un observador pasivo no puede calcularlas |
| C2 | Truncado, recombinación, reenvío a otro destinatario, reutilización entre destinos, épocas o secuencias, y ciclos |
| R1 | Un nodo solo ya no puede anunciar un coste más bajo que el que ve su vecino |
| R2 | Cada coste tiene dirección, extremo responsable de cada medida y resultado entero determinista |

### Riesgos que permanecen

C1:

- El mensaje 1 de IK es repetible. Un atacante puede forzar al respondedor a crear estado y gastar dos DH por repetición. Hace falta límite de tasa.
- Si la clave estática del respondedor se compromete, el atacante puede suplantar a cualquier iniciador en el mensaje 1 y descubrir la identidad de iniciadores pasados. Es una propiedad conocida de IK.
- El vínculo entre PK\_DH y Switch-ID depende del certificado que viaja en los payloads, cuyo formato y validación no están especificados aquí.
- Las claves deben vivir solo en memoria volátil. Reutilizar una clave tras un reinicio con el contador a cero rompe ChaCha20-Poly1305.

C2:

- Coste obsoleto: un nodo puede seguir presentando un bloque antiguo de su vecino con un coste más bajo, mientras no cambie `Route_SeqNo`. La exposición dura hasta el siguiente incremento de secuencia del origen.
- El agotamiento del espacio de 16 bits (hallazgo C3 de la auditoría) sigue abierto y permite repetir anuncios firmados antiguos.
- Dos nodos confabulados pueden simular un enlace entre ellos (wormhole). Ninguna cadena de firmas lo impide.
- R8 exige que cada verificador tenga el certificado de todos los firmantes del camino. La distribución de certificados no está definida.
- Coste: una firma por ruta y por vecino en cada anuncio, y 134 bytes por salto. No se ha medido.
- Las reglas estrictas de Ed25519 (R9) no se han probado con vectores no canónicos. El script usa la verificación de OpenSSL sin las comprobaciones adicionales de orden pequeño.

R1 y R2:

- Un receptor puede ocultar sus propios errores de recepción.
- Dos extremos confabulados pueden declarar cualquier coste.
- Autenticar una medida no la hace verdadera: un nodo comprometido informa de lo que quiere sobre su propio hardware.
- El término de latencia vale 0 en enlaces de menos de unos 100 km. Se conserva la fórmula de 3.3.3 sin rediseñarla.
- La fórmula ignora la velocidad por fibra. Con fibras de velocidades distintas no representa la capacidad.
- Los umbrales (ventanas de 10 s y 30 s, penalizaciones 50 y 200, 3 s de caducidad) no están calibrados.
- Se necesitan contadores FEC por fibra y marcas de tiempo en la MAC. No se ha comprobado su disponibilidad en ningún hardware concreto.

### Estándar existente frente a extensión KKUET

| Elemento | Origen |
| --- | --- |
| Handshake IK, `MixHash`, `MixKey`, `Split()`, formato de nonce | Noise Protocol Framework Rev. 34 |
| Contador explícito por datagrama | Noise §11.4 lo permite; el formato de cabecera es de KKUET |
| Prólogo `KKUET-E2E-v1`, `Receiver_Session_ID`, ventana anti-replay, política de renovación | Extensión KKUET |
| K-EXPORT (tercera salida de HKDF sobre `ck`) | Extensión KKUET. No está en Noise Rev. 34 |
| X25519, Ed25519, HMAC y HKDF con SHA-256, ChaCha20-Poly1305, SHA3-256 | RFC 7748, RFC 8032, RFC 2104, RFC 5869, RFC 8439, FIPS 202 |
| K-ROUTE-UPDATE completo: formato, `SigInput`, `Next_Switch_ID`, reglas R1 a R11 | Extensión KKUET. No es Babel (RFC 8966) ni interopera con él. La idea de firmar el siguiente destinatario es la de BGPsec (RFC 8205), sin compatibilidad de formato |
| Condición de factibilidad y números de secuencia | Derivados de RFC 8966, con las modificaciones ya señaladas en la auditoría |
| K-LINK-REPORT, fórmula de coste, regla del máximo, histéresis | Extensión KKUET. Babel deja el cálculo de la métrica a la implementación |

### Decisiones que necesita el ingeniero jefe

- [ ] Confirmar el ancho de `Target_Epoch_ID` (aquí 64 bits).
- [ ] Confirmar SHA-256 para `Prev_Block_Hash`, en lugar de SHA3-256.
- [ ] Decidir si K-EXPORT se incluye o se elimina.
- [ ] Fijar el número máximo de fibras por conector (aquí 64) y de saltos (aquí 32).
- [ ] Decidir si se acepta el riesgo de coste obsoleto o se limita con una caducidad firmada.

### Pruebas pendientes antes de dar nada por validado

1. Segunda implementación independiente de C1 y C2, en otro lenguaje y con otra biblioteca criptográfica, reproduciendo estos vectores.
2. Vectores negativos de Ed25519: S ≥ L, puntos de orden pequeño, codificaciones no canónicas.
3. Análisis formal de la cadena de rutas, con un atacante que controla un nodo certificado.
4. Calibración de umbrales y de la medida de latencia en hardware óptico real.

## Segunda ronda — alcance, entorno y pruebas ejecutadas

La segunda ronda cierra dos de los riesgos residuales, acota tres y deja dos abiertos por ser irresolubles con criptografía: la colusión entre nodos certificados y la veracidad física de la telemetría.

Tres piezas de la primera ronda quedan sustituidas:

- El datagrama E2E pasa a autenticar su cabecera (antes AAD vacío).
- El bloque de ruta crece de 134 a 150 bytes por el campo `Link_Session_ID`, y las etiquetas de dominio pasan a `KKUET-ROUTE-v2` y `KKUET-RBH-v2`.
- La medida de latencia usa solo marcas de tiempo propias (antes cuatro marcas, dos del vecino).

Entorno: Python 3.13.18 en Linux x86\_64; `cryptography` 50.0.1 sobre OpenSSL 4.0.2; PyNaCl 1.6.2 con su libsodium incluida (la versión de libsodium no se pudo leer). Todo sale de `kkuet_vectors_r2.py`; su salida completa está en `kkuet_vectors_r2.json`.

| Apartado | Pruebas ejecutadas | Resultado |
| --- | --- | --- |
| C1 AAD | 1 positiva, 6 negativas | Todas como se esperaba |
| C1 ventana | 18 casos dirigidos y 300 000 operaciones aleatorias contra un modelo de conjunto | 0 discrepancias |
| C2 adyacencia | 6 cadenas | 4 como se esperaba; 2 aceptadas que documentan riesgos abiertos |
| C2 frescura | 15 pasos de una máquina de estados con reloj simulado | Como se esperaba; 2 pasos documentan riesgos abiertos |
| C2 Ed25519 | 18 vectores contra 3 verificadores | La referencia KKUET rechaza los 17 negativos; OpenSSL acepta 6 de ellos y libsodium 1 |
| R1/R2 | Sondas simuladas con pérdidas, filtro de latencia, línea base | Simulación, no medición física |

Límite de estas pruebas: una sola implementación de referencia, de un solo autor, en un solo lenguaje. No dicen nada sobre interoperabilidad entre fabricantes.

## Ronda 2 · C1 — Cabecera autenticada y ventana anti-replay

El AAD de cada datagrama E2E son los 12 bytes de su cabecera, tal como viajan: `Receiver_Session_ID` (4) seguido de `Counter` (8). La ventana anti-replay es de 2048 posiciones y solo avanza después de verificar el tag.

Esto es una extensión KKUET: los mensajes de transporte de Noise Rev. 34 usan AD vacío. El handshake IK no cambia y sigue siendo conforme; el transporte deja de ser “mensaje de transporte Noise” en sentido estricto.

Beneficio real, sin exagerarlo: con claves distintas por sesión, un `Receiver_Session_ID` alterado ya fallaba. El AAD añade defensa en profundidad si dos sesiones compartieran clave por un error de implementación, y fija una regla única para quien implemente.

### Especificación

```
sellar(clave, sid, ctr, datos):
    cabecera = BE32(sid) || BE64(ctr)
    devolver cabecera || ChaCha20-Poly1305(clave, nonce = 00000000 || LE64(ctr), aad = cabecera, datos)

Estado del receptor por sesión: max (inicialmente vacío), bits[2048] (mapa circular, índice = ctr mod 2048)

recibir(dg):
    si longitud(dg) < 28: rechazar                      # 12 de cabecera + 16 de tag
    sid, ctr = cabecera
    si sid no es una sesión propia: rechazar
    si ctr = 2^64 - 1: rechazar                         # reservado
    si max no vacío y ctr <= max:
        si max - ctr >= 2048: rechazar                  # fuera de ventana
        si bits[ctr mod 2048] = 1: rechazar             # duplicado
    si el tag no verifica: rechazar                     # el estado NO cambia
    si max vacío o ctr > max:
        si max vacío o ctr - max >= 2048: poner bits a cero
        si no: poner a cero bits[x mod 2048] para x en max+1 .. ctr-1
        max = ctr
    bits[ctr mod 2048] = 1
    aceptar
```

La ventana cubre los contadores `max − 2047` a `max`, ambos incluidos.

### Vectores (ejecutados)

Clave `k_i2r` de la primera ronda, `Receiver_Session_ID` 0x11223344, datos ASCII `KKUET datagram 0`:

```
datagrama, Counter 0 = 112233440000000000000000ec5de2edfb40ae9cd04ad6e7c7258d623fa705e032387e825c287515141a21a8
```

| Caso AEAD | Resultado |
| --- | --- |
| Datagrama íntegro | Aceptado |
| `Receiver_Session_ID` alterado a 0x11223345 | Rechazado por tag |
| `Counter` alterado de 0 a 1 | Rechazado por tag |
| Datagrama con el formato de la primera ronda (AAD vacío) | Rechazado por tag |
| Clave de la dirección contraria | Rechazado por tag |
| Tag alterado | Rechazado por tag |
| Datagrama de 27 bytes | Rechazado por longitud |

Secuencia de ventana, en este orden sobre un mismo receptor:

| Counter recibido | Caso | Resultado | max después |
| --- | --- | --- | --- |
| 0 | Primer datagrama | Aceptado | 0 |
| 0 | Duplicado | Rechazado: duplicado | 0 |
| 1 | En orden | Aceptado | 1 |
| 5 | Salto adelante | Aceptado | 5 |
| 3 | Desordenado dentro de ventana | Aceptado | 5 |
| 3 | Duplicado del desordenado | Rechazado: duplicado | 5 |
| 3000 | Salto mayor que la ventana | Aceptado | 3000 |
| 953 | Límite inferior, max − 2047 | Aceptado | 3000 |
| 952 | Fuera de ventana, max − 2048 | Rechazado: antiguo | 3000 |
| 2 | Muy antiguo | Rechazado: antiguo | 3000 |
| 10⁹ | Falsificado, tag inválido | Rechazado: tag | 3000 |
| 3001 | Tras el falsificado | Aceptado | 3001 |
| 3002 | Otra `Session_ID` | Rechazado: sesión desconocida | 3001 |
| 2⁶⁴−1 | Contador reservado | Rechazado: reservado | 3001 |
| 5049 | Avance de exactamente 2048 | Aceptado | 5049 |
| 3001 | El max anterior | Rechazado: antiguo | 5049 |
| 7096 | Avance de 2047 | Aceptado | 7096 |
| 5050 | Hueco aún dentro de ventana | Aceptado | 7096 |

Contraste aleatorio: 300 000 contadores generados con semilla 20261229, con saltos y desorden de hasta 3000 posiciones, comparados con un modelo que guarda el conjunto de aceptados. 215 423 aceptados, 0 discrepancias.

### Riesgos que siguen abiertos

- 2048 posiciones es un valor sin justificar con tráfico real. Con reparto sobre muchas fibras a alta velocidad, el desorden puede superarlo y causar pérdidas legítimas. Hay que medirlo.
- Un datagrama descartado por antiguo es indistinguible de una pérdida. Conviene un contador de descartes por motivo.
- La comprobación de ventana ocurre antes del descifrado: un atacante que inyecta basura obliga a una verificación de tag por paquete con contador nuevo. Es un coste, no una rotura.
- La implementación de referencia limpia el mapa bit a bit. Una implementación hardware lo hará por palabras; ese código no está probado aquí.

## Ronda 2 · C2 — Prueba de adyacencia por salto

La cadena puede demostrar que dos identidades certificadas declaran, las dos, un enlace entre ellas ligado a una sesión de enlace concreta. No puede demostrar que ese enlace sea una fibra directa. Dos nodos coludidos siguen pudiendo declarar un enlace inexistente: la prueba 05 lo acepta, y así debe constar.

### Tres niveles que no deben confundirse

| Nivel | Qué demuestra | Mecanismo | Quién puede verificarlo |
| --- | --- | --- | --- |
| Identidad | Quién firmó el bloque | Firma Ed25519 y certificado | Cualquier nodo |
| Conectividad lógica | Que los dos extremos de un salto reconocen la misma sesión de enlace autenticada | `Next_Switch_ID` en el bloque i−1, firma del bloque i sobre `Prev_Block_Hash`, y `Link_Session_ID` | El acuerdo entre extremos, cualquier nodo. Que la sesión está viva, solo el vecino directo |
| Proximidad física | Nada con certeza. Solo indicios | Tiempo de ida y vuelta frente a la línea base de puesta en servicio; potencia óptica y sensores del conector | Solo los dos extremos, y solo si son honestos |

### Especificación

Cada bloque añade un campo de 16 bytes. Formato del bloque v2, 150 bytes:

| Desplazamiento | Longitud | Campo |
| --- | --- | --- |
| 0 | 32 | `Signer_Switch_ID` |
| 32 | 32 | `Next_Switch_ID` |
| 64 | 16 | `Link_Session_ID` del enlace Signer–Next |
| 80 | 2 | `Out_Cost` |
| 82 | 2 | `In_Cost` |
| 84 | 2 | `Cumulative_Metric` |
| 86 | 64 | `Signature` |

```
Link_Session_ID = SHA-256( "KKUET-LSID-v1" || 0x00 0x00 0x00 || Transcript_Hash_Enlace )[0..15]

SigInput_i (177 bytes) = "KKUET-ROUTE-v2" || 0x00 0x00 || Target_Switch_ID || Target_Epoch_ID || Route_SeqNo || i
                         || Prev_Block_Hash_i || bloque_i[0..85]
Prev_Block_Hash_i      = SHA-256( "KKUET-RBH-v2" || 0x00×4 || SigInput_{i-1} || Signature_{i-1} )

Al extender (nodo S_i que recibe de S_{i-1}):
    exigir Link_Session_ID del último bloque = sesión de enlace viva por la que llegó el anuncio    # R12
    Out_Cost_i = coste medido en ESA sesión de enlace, no en otro enlace paralelo con el mismo vecino
    firmar el bloque i  → la firma cubre Prev_Block_Hash, luego cofirma el Link_Session_ID del bloque i-1
```

`Transcript_Hash_Enlace` es el hash del handshake de enlace de 3.3.3, que no tengo. En los vectores se sustituye por SHA-256 de una etiqueta ASCII.

Qué aporta `Link_Session_ID`, sin exagerar: separa enlaces paralelos entre los mismos dos switches, de modo que `In_Cost` y `Out_Cost` se refieren al mismo enlace; invalida ante el vecino directo los bloques de una sesión anterior; y deja un registro firmado por ambos extremos, útil para auditoría. No añade ninguna garantía física.

### Análisis de ataques

| Atacante | ¿Lo impide la cadena? | Qué queda |
| --- | --- | --- |
| Nodo remoto M con certificado válido que extiende un bloque no dirigido a él | Sí, R4. Probado | Nada |
| Nodo que presenta un bloque de una sesión de enlace anterior | Sí ante el vecino directo, R12. Probado | Un tercero no puede saber si la sesión sigue viva |
| Relé externo sin claves entre A y B honestos (wormhole de capa física) | No. La cadena es idéntica a la legítima. Prueba 06 | A y B pueden detectar retardo añadido frente a la línea base; un relé que añade menos que la tolerancia es invisible. No puede leer ni alterar tráfico, solo retrasar o cortar |
| Dos nodos certificados X e Y coludidos, sin enlace físico, unidos por un túnel | No. Ambos firman lo que quieran. Prueba 05 aceptada con coste 1 | Atraen tráfico hacia nodos que ya están comprometidos. Ninguna firma lo evita |
| Un nodo comprometido cuya clave se usa en dos lugares | No | Depende de que la clave no sea extraíble del hardware |

Medida que reduce la colusión, pendiente de decisión: una lista de adyacencias permitidas firmada por la CA en el momento de la puesta en servicio. Limita los enlaces falsos a los que el operador autorizó, a cambio de gestión manual de topología. No está incorporada.

### Vectores (ejecutados)

```
Link_Session_ID A–B = a14299e364608dd85b2f01e3ec6e6a43      (etiqueta "link A-B session 1")
Link_Session_ID B–C = 2ce75abcba6db320677295db30bda892      (etiqueta "link B-C session 2")

Bloque 1 — B firma para C, mismas claves, época, secuencia y costes que en la primera ronda
Prev_Block_Hash_1 = ffeda747021fcbdfcc45d4d4ccedf0cdf662da78d6e4ab8442849dea98dbac2c
SigInput_1 = 4b4b5545542d524f5554452d76320000
             c2d2a86c4e59dff1707fb5eb50aa1d96c40912180e99c81759510851ffe4e922
             0000000000000007 0102 01
             ffeda747021fcbdfcc45d4d4ccedf0cdf662da78d6e4ab8442849dea98dbac2c
             c8e0c7e51c5edc1fcb15cf9bebf85b10cced5fef695669a9d9a2128eac2e8cf3
             07ec28be16a811a6fd6ca5b4ed121ecd1e3a1fa5ae92be94d794f67188fe6fe2
             2ce75abcba6db320677295db30bda892
             00c8 0190 00c8
Signature_1 = 4f3e5e5604c7d43d20b8243abe3b564c79362b165cdec9feeda2976ae9cae735
              7abbb999c434187395ece6c748ee9116891c630f031b179dbc4017f5d667690f
```

Las firmas de estas cadenas se verifican con el verificador estricto de referencia del apartado de Ed25519.

| Prueba | Resultado |
| --- | --- |
| 01 B verifica el anuncio de A | Aceptado, métrica 200 |
| 02 C verifica el anuncio de B | Aceptado, métrica 601 |
| 03 Bloque de B con el `Link_Session_ID` de una sesión anterior | Rechazado por R12 |
| 04 M, con certificado válido, extiende el bloque de A dirigido a B | Rechazado por R4 |
| 05 X e Y coludidos declaran un enlace inexistente con coste 1 | **Aceptado**, métrica 101. Riesgo abierto |
| 06 Relé externo sin claves entre A y B | **Aceptado**: la cadena es la misma que en 01. Riesgo abierto |

### Riesgos que siguen abiertos

- Colusión entre nodos certificados adyacentes en la cadena. Sin solución criptográfica.
- Relé físico transparente por debajo de la resolución de la medida de retardo.
- Ningún tercero puede comprobar que un `Link_Session_ID` corresponde a un handshake real: solo ve que los dos extremos lo firmaron.
- 16 bytes más por salto: 150 bytes por bloque.

## Ronda 2 · C2 — Frescura de los anuncios

Un anuncio antiguo con métrica favorable deja de aceptarse como mucho 180 s después de que el receptor viera por primera vez su número de secuencia, o antes si llega una secuencia más nueva. La caducidad usa solo el reloj monotónico local: no depende de la hora UTC.

El formato no cambia. Cambian las reglas del origen y del receptor.

### Especificación

Parámetros provisionales: `T_REFRESH` = 60 s, `T_VALID` = 180 s, `T_MIN_INC` = 15 s.

Origen:

- Incrementa `Route_SeqNo` cada `T_REFRESH`, aunque nada haya cambiado, y vuelve a firmar su bloque.
- Atiende K-SEQNO-REQ incrementando como mucho una vez cada `T_MIN_INC`.
- Dentro de una época la secuencia nunca da la vuelta. Tras 65535 viene (época + 1, secuencia 1). La comparación es de enteros, sin aritmética modular.
- Tras un reinicio, incrementa la época persistente antes de anunciar nada y empieza en secuencia 1.

Receptor, por cada destino, guarda (época, secuencia, primer\_visto) en memoria:

```
comprobar(destino, época, seq, ahora):            # ahora = reloj monotónico local, en segundos
    e = estado[destino]
    si e vacío:              estado = (época, seq, ahora); aceptar
    si época < e.época:      rechazar                               # R13 época antigua
    si época > e.época:      estado = (época, seq, ahora); aceptar
    si seq > e.seq:          estado = (época, seq, ahora); aceptar
    si seq < e.seq:          rechazar                               # R14 secuencia antigua
    si ahora - e.primer_visto > T_VALID: rechazar                   # R15 caducado
    aceptar

siguiente(época, seq) = (época + 1, 1) si seq = 65535, y (época, seq + 1) en otro caso
```

Una ruta instalada se retira cuando su secuencia caduca según R15 y no ha llegado otra más nueva.

### Comportamiento por situación

| Situación | Comportamiento |
| --- | --- |
| Bloque antiguo con coste más bajo, misma secuencia | Aceptable hasta `T_VALID` desde que el receptor vio esa secuencia. Después, R15 |
| Bloque antiguo de una secuencia anterior | Rechazado por R14 en cuanto el receptor conoce una secuencia más nueva |
| Reinicio del origen | Época nueva. Todo lo firmado en épocas anteriores queda rechazado por R13 |
| Agotamiento de secuencia | Época nueva. Con refresco normal, cada 45,5 días; con incrementos forzados al máximo ritmo, cada 11,4 días |
| Partición | El lado sin el origen deja de recibir secuencias nuevas y retira la ruta a los 180 s. Es lo correcto: el destino es inalcanzable. Los destinos del propio lado siguen refrescándose |
| Fin de la partición | Llega una secuencia o época más nueva y se acepta de inmediato |
| Reinicio del receptor | Pierde el estado. Ver riesgos |

### Pruebas ejecutadas

Máquina de estados con reloj simulado, destino A:

| t (s) | Época, secuencia | Caso | Resultado |
| --- | --- | --- | --- |
| 0 | 7, 100 | Primer anuncio | Aceptado |
| 50 | 7, 100 | Bloque antiguo favorable, misma secuencia | **Aceptado.** Riesgo abierto, acotado a 180 s |
| 60 | 7, 101 | Refresco del origen | Aceptado |
| 61 | 7, 100 | Anuncio antiguo tras ver 101 | Rechazado, R14 |
| 240 | 7, 101 | Límite exacto, 180 s | Aceptado |
| 241 | 7, 101 | Un segundo después | Rechazado, R15 |
| 1000 | 7, 101 | Partición sin refrescos | Rechazado, R15 |
| 1001 | 7, 115 | Fin de la partición | Aceptado |
| 1100 | 8, 1 | Reinicio del origen | Aceptado |
| 1101 | 7, 65000 | Repetición de la época 7 | Rechazado, R13 |
| 1200 | 8, 65535 | Última secuencia de la época | Aceptado |
| 1260 | 9, 1 | Agotamiento | Aceptado |

Receptor recién reiniciado, sin estado:

| t (s) | Época, secuencia | Caso | Resultado |
| --- | --- | --- | --- |
| 0 | 7, 65000 | Anuncio antiguo de una época superada | **Aceptado.** Riesgo abierto |
| 5 | 9, 1 | Un vecino honesto entrega la época vigente | Aceptado |
| 6 | 7, 65000 | El mismo anuncio antiguo | Rechazado, R13 |

`siguiente` probado en (7, 1) → (7, 2), (7, 65534) → (7, 65535) y (7, 65535) → (8, 1).

Estas pruebas ejercitan las reglas R13 a R15 aisladas. No son una simulación de red: no hay convergencia, ni varios caminos, ni interacción con la condición de factibilidad.

### Riesgos que siguen abiertos

- Dentro de una misma secuencia, un nodo malicioso puede seguir usando el bloque más barato de su vecino durante un máximo de `T_VALID`. Bajar `T_REFRESH` reduce la ventana y sube la carga de firmas.
- Un receptor reiniciado, o un nodo nuevo, acepta anuncios de épocas superadas hasta que un vecino honesto le entrega la vigente. Cerrarlo exige guardar la época por destino en almacenamiento persistente.
- Un nodo cuyo único camino pasa por el atacante no tiene con qué comparar.
- Cada refresco obliga a todos los nodos a volver a firmar sus bloques para ese destino: una firma por ruta y por vecino cada 60 s. No se ha medido.
- Cada agotamiento o reinicio escribe en el contador persistente del TPM. Hay que comprobar su resistencia de escritura en el chip elegido; un atacante puede forzar una escritura cada 11,4 días.
- No se ha añadido caducidad firmada en hora UTC. Dependería de los problemas de reloj F1 y F2 de la auditoría, que siguen sin resolver.

## Ronda 2 · C2 — Pruebas negativas de Ed25519

Ninguna de las dos bibliotecas probadas aplica por sí sola las reglas estrictas que KKUET necesita. OpenSSL 4.0.2 aceptó 6 de los 17 vectores negativos y la libsodium de PyNaCl 1.6.2 aceptó 1. Un verificador KKUET no puede limitarse a llamar a la función de verificación de la biblioteca.

El riesgo no es una falsificación contra una clave honesta. Es la divergencia: dos fabricantes que aceptan y rechazan la misma ruta, y claves degeneradas cuya firma vale para cualquier mensaje.

### Especificación: verificación estricta KKUET

```
verificar(pk, msg, sig):
    V1  longitud(pk) = 32 y longitud(sig) = 64
    V2  S = LE(sig[32..63]);  exigir S < L
    V3  A = decodificar(pk): exigir y < p, punto en la curva, y no (x = 0 con bit de signo 1)
        exigir [8]A ≠ identidad                 # orden pequeño
        exigir [L]A = identidad                 # sin componente de torsión
    V4  R = decodificar(sig[0..31]) con las mismas reglas de codificación
        exigir [8]R ≠ identidad
    V5  k = SHA-512(sig[0..31] || pk || msg) mod L
        exigir codificar([S]B − [k]A) = sig[0..31]      # ecuación sin cofactor, comparación de bytes
```

- V3 se ejecuta una vez por certificado, al validarlo, y se guarda el resultado. Cuesta una multiplicación escalar completa.
- La verificación por lotes queda prohibida: no garantiza el mismo resultado que la ecuación sin cofactor en casos como N15 y N17. No la he probado.
- Base: RFC 8032 §5.1.7. Las comprobaciones de orden pequeño y de torsión, y la obligación de usar la ecuación sin cofactor, son requisitos añadidos por KKUET; RFC 8032 permite ambas ecuaciones.

### Resultados observados

Clave de prueba: semilla de 32 bytes 0xE5. Cada vector, con clave, mensaje y firma en hexadecimal, está en `kkuet_vectors_r2.json`.

| Vector | Referencia KKUET | OpenSSL 4.0.2 | libsodium (PyNaCl 1.6.2) |
| --- | --- | --- | --- |
| P0 Firma válida | Acepta | Acepta | Acepta |
| N1 Mensaje alterado | Rechaza, V5 | Rechaza | Rechaza |
| N2 S no canónico, S + L | Rechaza, V2 | Rechaza | Rechaza |
| N3 S = L | Rechaza, V2 | Rechaza | Rechaza |
| N4 A = identidad, R = rB, S = r | Rechaza, V3 | **Acepta** | Rechaza |
| N5 A de orden 8, con k múltiplo de 8 | Rechaza, V3 | **Acepta** | Rechaza |
| N6 R = identidad, firmante legítimo | Rechaza, V4 | **Acepta** | Rechaza |
| N7 A = identidad codificada con y = p + 1 | Rechaza, V3 | **Acepta** | Rechaza |
| N8 R = identidad codificada con y = p + 1 | Rechaza, V4 | Rechaza | Rechaza |
| N9 A con x = 0 y bit de signo 1 | Rechaza, V3 | **Acepta** | Rechaza |
| N10 A fuera de la curva (y = 2) | Rechaza, V3 | Rechaza | Rechaza |
| N11 R fuera de la curva | Rechaza, V4 | Rechaza | Rechaza |
| N12 Firma de 63 bytes | Rechaza, V1 | Rechaza | Rechaza |
| N13 Firma de 65 bytes | Rechaza, V1 | Rechaza | Rechaza |
| N14 Clave pública de 31 bytes | Rechaza, V1 | Rechaza | Rechaza |
| N15 A de orden mixto, válida solo con cofactor | Rechaza, V3 | Rechaza | Rechaza |
| N16 A de orden mixto, con k múltiplo de 8 | Rechaza, V3 | **Acepta** | **Acepta** |
| N17 R de orden mixto, válida solo con cofactor | Rechaza, V5 | Rechaza | Rechaza |

Lectura de la tabla:

- N4, N5, N7 y N9 son firmas que valen sin conocer ninguna clave privada, contra una clave pública degenerada. En KKUET solo importan si la CA certifica una clave así; V3 en la validación del certificado lo impide.
- N16 muestra que rechazar el orden pequeño no basta: hace falta comprobar \[L\]A = identidad.
- N6 es una firma legítima de quien tiene la clave. Se rechaza solo para que todos los verificadores coincidan.

### Qué está probado y qué no

- Probado: el verificador de referencia en Python puro rechaza los 17 negativos y acepta el positivo. También verificó todas las cadenas de la prueba de adyacencia.
- Probado: el comportamiento de esas dos versiones concretas de biblioteca con estos 18 vectores, a través de sus envoltorios de Python.
- No probado: otras versiones, otras bibliotecas (BoringSSL, implementaciones en hardware, HSM o TPM), ni las mismas bibliotecas llamadas desde C con otras opciones.
- No probado: que estos 17 vectores cubran todos los casos límite. No he ejecutado conjuntos públicos de vectores como Wycheproof.
- El verificador de referencia no es de tiempo constante ni está revisado por terceros. Sirve para definir el comportamiento, no para producción.

### Riesgos que siguen abiertos

- Un fabricante que use la verificación de su biblioteca sin V3 y V4 divergirá en N4 a N9 y N16.
- El coste de V3 por certificado y de la ecuación sin lotes no está medido.
- La firma, a diferencia de la verificación, no se ha auditado: si un firmante usa un generador de nonces defectuoso, pierde la clave.

## Ronda 2 · R1 y R2 — Errores ocultos, informes falsos y latencia

Tres medidas reducen lo que un extremo puede falsear: sondas con nonce que el emisor verifica sin fiarse de los contadores del receptor, latencia calculada solo con marcas de tiempo propias, y comprobaciones de verosimilitud de los informes. Ninguna convierte la telemetría en una prueba física, y ninguna sirve contra dos extremos coludidos.

### Qué puede falsear cada extremo y qué lo limita

| Manipulación | Antes | Con estas medidas |
| --- | --- | --- |
| El receptor Y oculta pérdidas de tramas | Indetectable para X | X las mide con sondas. Y no puede acusar recibo de una sonda que no recibió |
| Y oculta degradación previa al FEC, sin pérdida de tramas | Indetectable | Sigue indetectable. No afecta todavía al tráfico |
| Y declara fibras bloqueadas que X no transmite | Sin efecto en el coste | Sin efecto, y además genera alarma |
| Y declara un tiempo de respuesta inflado para acortar el RTT | Rebajaba el RTT calculado | Sin efecto: el campo ya no se usa |
| Y retrasa sus respuestas | Sube el RTT | Sube el RTT. Permitido: cada nodo puede encarecer sus enlaces |
| X miente sobre su propia medida | Limitado por la regla del máximo | Igual |
| Relé externo que añade retardo | Invisible en el coste | Alarma si supera la tolerancia respecto a la línea base |
| X e Y coludidos | Sin límite | Sin límite |

### Especificación

Sondas (K-LINK-PROBE), dentro del cifrado por salto:

```
X envía 100 sondas/s (provisional). Sonda = Probe_ID (uint32 creciente) || Nonce (8 bytes aleatorios)
Y acusa cada 256 sondas:  First_Probe_ID || Bitmap (256 bits) || Xor (8 bytes)
    Xor = XOR de los nonces de las sondas marcadas en Bitmap
X comprueba: XOR de sus propios nonces marcados = Xor
    si no coincide: acuse inválido → las 256 sondas cuentan como perdidas, y alarma
    si coincide:    perdidas = 256 − bits a 1
Sobre las últimas 4096 sondas:
    Penalty_Probe = 200 si perdidas ≥ 1 %;  50 si perdidas ≥ 0,1 %;  0 en otro caso
Vista de X para coste(X→Y): usa max( RX_Penalty declarado por Y, Penalty_Probe )
```

Latencia:

```
RTT_bruto = t4 − t1          # ambas marcas tomadas por X en su MAC; no se resta nada declarado por Y
RTT_us    = mínimo de las últimas 8 muestras de RTT_bruto
Línea base: RTT_base_us se registra en la puesta en servicio del enlace
    si |RTT_us − RTT_base_us| > 2 µs (provisional): alarma al operador. El coste no cambia por la alarma
```

Verosimilitud de K-LINK-REPORT:

- `Report_Seq` estrictamente creciente; `Echo_Peer_Seq` no mayor que el último enviado.
- `RX_Locked` del vecino fuera de mi `TX_Enabled`: esas fibras no cuentan y se genera alarma.
- Un vecino con alarmas repetidas no se penaliza automáticamente en el coste. Se informa al operador: puede ser un fallo, no un ataque.

### Pruebas ejecutadas (simulación)

Sondas, 4096 por caso, generador con semilla 5:

| Caso | Contadas como perdidas | Acuses inválidos | Penalty\_Probe |
| --- | --- | --- | --- |
| Receptor honesto, sin pérdidas | 0 | 0 | 0 |
| Receptor honesto, 0,5 % de pérdidas | 23 | 0 | 50 |
| Receptor honesto, 2 % de pérdidas | 83 | 0 | 200 |
| Receptor con 2 % de pérdidas que declara haberlo recibido todo | 4096 | 16 de 16 | 200 |

Efecto en el coste: 8 fibras, RTT 40 µs, el receptor declara penalización 0 y la sonda mide un 2 %. La vista del emisor pasa de 100 a 300.

| Caso de latencia | Muestras (µs) | RTT\_us |
| --- | --- | --- |
| Enlace estable | 40, 41, 40, 42, 40, 41, 40, 40 | 40 |
| Una respuesta retrasada por el vecino | 40, 41, 9000, 42, 40, 41, 40, 40 | 40 |
| El vecino retrasa todas las respuestas 5 ms | 5040 … 5042 | 5040 |
| El vecino declara 10 ms de tiempo de respuesta | 40, 41, 40, 42, 40, 41, 40, 40 | 40 |

Línea base de 40 µs con tolerancia de 2 µs: 42 µs no genera alarma; 43 µs y 240 µs sí. Verosimilitud: con `TX_Enabled` 0x0F y un vecino que declara `RX_Locked` 0xFF, cuentan 4 fibras y se marcan 0xF0 como inverosímiles.

Todo esto es simulación con pérdidas independientes generadas por software. No hay ningún enlace óptico detrás.

### Riesgos que siguen abiertos

- La sonda mide pérdida de tramas en el camino de ida más el de vuelta del acuse. No separa direcciones: una pérdida en el retorno encarece la dirección equivocada.
- Resolución estadística: con 4096 sondas no se distingue nada por debajo de un 0,1 % aproximado. Detectar una pérdida de 10⁻⁴ exige unas 30 000 sondas, cinco minutos a 100 por segundo. Las tasas de error que importan en óptica están muchos órdenes por debajo y quedan fuera de alcance.
- Un receptor malicioso puede tratar las sondas mejor que el tráfico normal, porque las distingue tras descifrarlas. Las pérdidas físicas no las puede ocultar; las que él mismo provoca sobre el tráfico, sí.
- 1 µs de RTT equivale a unos 100 m de fibra. Un relé o derivación más corto que la tolerancia es invisible, y una derivación pasiva no añade retardo.
- La línea base y las alarmas dependen de un operador que las atienda. No cambian el encaminamiento.
- Las marcas de tiempo en la MAC con resolución inferior al microsegundo son un requisito de hardware sin comprobar.
- Un nodo comprometido informa lo que quiere sobre su propio hardware, firmado y autenticado. Eso no tiene arreglo dentro del protocolo.

## Tercera ronda — alcance, entorno y pruebas ejecutadas

La tercera ronda resuelve las cuatro cuestiones pedidas y, al analizar las sondas, encuentra un fallo real en el acuse XOR de la segunda ronda: un receptor malicioso podía acusar tramas que no pasaron la verificación de integridad. Queda sustituido.

Cambios de formato respecto a la segunda ronda:

- El bloque de ruta pasa de 150 a 152 bytes por el campo `Block_Rev`. Etiquetas de dominio `KKUET-ROUTE-v3` y `KKUET-RBH-v3`.
- `Link_Session_ID` se deriva de un transcript de handshake de enlace con bytes definidos, en lugar de una etiqueta ASCII.
- El acuse de sondas XOR se sustituye por un acuse con token derivado de la trama completa.
- `Target_Epoch_ID` se compone de contador de arranque y contador de vueltas.

Entorno: el mismo de la segunda ronda (Python 3.13.18, `cryptography` 50.0.1 sobre OpenSSL 4.0.2, Linux x86\_64). Script `kkuet_vectors_r3.py`, salida `kkuet_vectors_r3.json`. En este script las firmas se verifican con la función de OpenSSL, porque todas las claves son honestas; el verificador estricto sigue siendo el de la segunda ronda.

| Apartado | Pruebas ejecutadas | Naturaleza |
| --- | --- | --- |
| Contenido único | 14 anuncios firmados reales contra una máquina de estados | Implementación de referencia. 1 caso documenta un riesgo abierto |
| Link\_Session\_ID | 1 handshake completo con X25519 y Ed25519 reales, 9 comprobaciones | Implementación de referencia de un transcript propuesto |
| Sondas | Cálculo de probabilidades; ataque real al esquema anterior; 6 casos del acuse nuevo; simulación de ida y vuelta | Cálculo y simulación. No es una prueba de seguridad |
| Identificadores y estado | Probabilidades de colisión; 200 000 asignaciones; 5 casos de carga de estado | Implementación de referencia con el TPM sustituido por un marcador |

Nada de esto se ha ejecutado sobre un TPM, un enlace óptico ni una segunda implementación.

## Ronda 3 · Contenido único por época y secuencia

Cada bloque lleva un número de revisión firmado, y el receptor guarda por destino la revisión y el resumen de cada arista (firmante, siguiente) que ha visto en la secuencia vigente. Un bloque con revisión inferior a la conocida se rechaza; dos contenidos distintos con la misma revisión se rechazan y dejan prueba firmada de la equivocación.

Límite que no desaparece: un receptor solo puede rechazar una revisión antigua si ha visto la nueva. Si el único camino por el que llegaría la nueva es el propio atacante, la antigua se acepta hasta que caduca (prueba 14).

### Qué se firma

Bloque v3, 152 bytes. Se añade `Block_Rev`:

| Desplazamiento | Longitud | Campo |
| --- | --- | --- |
| 0 | 32 | `Signer_Switch_ID` |
| 32 | 32 | `Next_Switch_ID` |
| 64 | 16 | `Link_Session_ID` |
| 80 | 2 | `Block_Rev` (uint16) |
| 82 | 2 | `Out_Cost` |
| 84 | 2 | `In_Cost` |
| 86 | 2 | `Cumulative_Metric` |
| 88 | 64 | `Signature` |

`SigInput_i` (179 bytes) = `"KKUET-ROUTE-v3"` ‖ 0x00 0x00 ‖ destino ‖ época ‖ secuencia ‖ i ‖ `Prev_Block_Hash_i` ‖ bloque\_i\[0..87\].

Regla del firmante: para un mismo (destino, época, secuencia, siguiente), `Block_Rev` empieza en 0 y sube en 1 cada vez que firma un `SigInput` distinto, sea por cambio de coste propio o porque cambió el bloque anterior. Vuelve a 0 con cada secuencia nueva. Si llegara a 65535, el nodo deja de reanunciar hasta la secuencia siguiente.

### Qué se almacena

```
estado[destino] = { época, secuencia, primer_visto,
                    aristas: (Signer, Next) → (Block_Rev máximo visto, SHA-256(SigInput)) }     # máx. 256 aristas

recibir(anuncio, vecino, ahora):
    aplicar R1..R12                                         # formato, cadena, firmas, sesión de enlace
    aplicar R13..R15                                        # época, secuencia, caducidad
    si (época, secuencia) es más nueva: tabla de aristas vacía
    para cada bloque del anuncio, SIN modificar todavía el estado:
        si la arista existe en la tabla:
            si Block_Rev < guardado:                            rechazar    # R16 bloque sustituido
            si Block_Rev = guardado y resumen ≠ guardado:       rechazar    # R17 equivocación; conservar ambos bloques como prueba
    si la tabla superaría 256 aristas:                          rechazar    # R18
    confirmar: guardar (Block_Rev, resumen) de todos los bloques
```

### Los cuatro casos

| Caso | Cómo se reconoce | Resultado |
| --- | --- | --- |
| Variantes legítimas por distintos vecinos | Aristas distintas: cambia el firmante final, y el bloque del origen tiene otro `Next` | Aceptadas; conviven |
| Cambio legítimo de coste | Misma arista, `Block_Rev` mayor | Aceptado; sustituye al anterior |
| Reutilización de un anuncio antiguo | Misma arista, `Block_Rev` menor que el visto, en cualquier posición de la cadena | Rechazado, R16 |
| Dos anuncios distintos del mismo vecino, misma época y secuencia | Si difieren en revisión, vale la mayor. Si tienen la misma revisión y distinto contenido | Rechazado, R17 |

### Vectores (ejecutados)

Época 176093659136 (arranque 41, vuelta 0), secuencia 0x0102. Receptor C con vecinos B, D y E. Los anuncios completos en hexadecimal, incluidos el de revisión 0, el de revisión 1 y el equívoco, están en el JSON.

| t (s) | Caso | Resultado |
| --- | --- | --- |
| 0 | 01 Anuncio de B, revisión 0 | Aceptado, métrica 601 |
| 5 | 02 El mismo anuncio, idéntico | Aceptado |
| 6 | 03 Variante por el vecino D, misma época y secuencia | Aceptado, métrica 450 |
| 20 | 04 B firma revisión 1 con `In_Cost` 800 | Aceptado, métrica 1000 |
| 25 | 05 Se presenta otra vez la revisión 0 de B | Rechazado, R16 |
| 26 | 06 Otro contenido de B con revisión 1 | Rechazado, R17 |
| 30 | 07 C aprende por E que el bloque A→B está en revisión 1 | Aceptado, métrica 850 |
| 31 | 08 B presenta su revisión 2 sobre el bloque A→B revisión 0 | Rechazado, R16 sobre el bloque de A |
| 32 | 09 B presenta su revisión 2 sobre A→B revisión 1 | Aceptado, métrica 1300 |
| 60 | 10 Secuencia nueva, revisiones a 0 | Aceptado |
| 61 | 11 Anuncio de la secuencia anterior | Rechazado, R14 |
| 62 | 13 `Block_Rev` alterado en tránsito | Rechazado, R9 |
| 241 | 12 Misma secuencia fuera de plazo | Rechazado, R15 |
| 25 | 14 Receptor que nunca vio la revisión 1 recibe la revisión 0 | **Aceptado.** Riesgo abierto |

### Riesgos pendientes

- El caso 14: sin un segundo camino que traiga la revisión nueva, la antigua vale hasta 180 s.
- El bloque que un vecino firma para el atacante solo viaja a través del atacante. Nadie más puede saber que existe una revisión posterior.
- R17 puede dispararse contra un nodo honesto si su vecino de arriba firma dos veces el mismo contenido con firmas distintas, porque el resumen cubre el hash del bloque anterior. Ed25519 determinista no lo hace, pero un firmante no conforme sí.
- La tabla de 256 aristas por destino es un límite arbitrario. Un atacante con muchos caminos puede llenarla y provocar R18 sobre rutas legítimas.
- Memoria: hasta 256 × 66 bytes por destino. No está medido a escala de red.
- La prueba de equivocación se conserva, pero no hay definido ningún mecanismo para comunicarla ni para revocar al nodo.

## Ronda 3 · Link\_Session\_ID a partir de un transcript real

`Link_Session_ID` son los 16 primeros bytes de un hash sobre los dos mensajes K-HELLO completos, que contienen las identidades, los contadores de arranque, los nonces y las claves efímeras de ambos extremos. Ambos extremos firman ese mismo hash.

Advertencia de alcance: no tengo los formatos binarios de K-HELLO y K-KEY-CONFIRM de KKUET 3.3.3. El formato siguiente es una propuesta coherente con el resumen que recibí (efímeras X25519, autenticación Ed25519, HKDF-SHA256, confirmación de clave). Si el K-HELLO de 3.3.3 difiere, se sustituyen sus bytes; la regla de derivación no cambia. El vector es reproducible, pero es el vector de esta propuesta.

### Bytes del transcript

K-HELLO, 92 bytes:

| Desplazamiento | Longitud | Campo |
| --- | --- | --- |
| 0 | 1 | Tipo: 0x01 iniciador, 0x02 respondedor |
| 1 | 1 | Versión: 0x03 |
| 2 | 2 | `Port_ID` del emisor |
| 4 | 32 | `Switch_ID` del emisor |
| 36 | 8 | `Boot_Counter` del emisor (uint64) |
| 44 | 16 | `Session_Nonce` aleatorio |
| 60 | 32 | Clave efímera X25519 pública |

El iniciador es el extremo con `Switch_ID` menor, comparado byte a byte. Así ambos construyen el transcript en el mismo orden sin negociación.

```
TH        = SHA-256( "KKUET-LINK-TH-v1" || HELLO_I || HELLO_R )                 # etiqueta de 16 bytes exactos
AUTH_I    = Ed25519.Sign( SK_ID iniciador,  "KKUET-LINK-AU-I" || 0x00 || TH )
AUTH_R    = Ed25519.Sign( SK_ID respondedor, "KKUET-LINK-AU-R" || 0x00 || TH )
dh        = X25519( efímera propia, efímera del otro )                         # abortar si es todo ceros
PRK       = HMAC-SHA256( clave = TH, datos = dh )                               # HKDF-Extract
k_i2r     = HMAC-SHA256( PRK, "KKUET-LINK i2r" || 0x01 )                        # HKDF-Expand, 32 bytes
k_r2i     = HMAC-SHA256( PRK, "KKUET-LINK r2i" || 0x01 )
k_conf    = HMAC-SHA256( PRK, "KKUET-LINK confirm" || 0x01 )
CONFIRM_I = HMAC-SHA256( k_conf, "I" || TH );   CONFIRM_R = HMAC-SHA256( k_conf, "R" || TH )

Link_Session_ID = SHA-256( "KKUET-LSID-v1" || 0x00 0x00 0x00 || TH )[0..15]
```

### Qué garantiza cada elemento

| Pregunta | Respuesta |
| --- | --- |
| Vinculación de identidades | Los dos `Switch_ID` están dentro de TH, y cada extremo firma TH con su clave de identidad. Cada uno declara así con quién cree hablar |
| Sesión antigua frente a nueva | Cada sesión tiene nonces y efímeras nuevos, luego otro TH y otro identificador. No hay orden entre identificadores: un nodo solo reconoce como viva la última sesión completada en ese puerto |
| Reutilización tras reinicio | `Boot_Counter` entra en TH. Aunque el generador aleatorio repita nonce y efímera tras un reinicio, el identificador cambia. Basta con que cambie la aportación de uno de los dos extremos |
| Enlaces paralelos | `Port_ID` de cada extremo entra en TH |
| ¿Es secreto? | No. Se calcula con datos que viajan en claro. Es un identificador; va en bloques de ruta públicos |
| Colisión | 128 bits: despreciable para cualquier número realista de sesiones |

### Vector completo (ejecutado)

A es el iniciador (su `Switch_ID` es menor). A: puerto 1, arranque 41, nonce `10…1f`, efímera privada `80…9f`. B: puerto 4, arranque 17, nonce `30…3f`, efímera privada `a0…bf`. Claves de identidad: las de las rondas anteriores.

```
HELLO_I = 01 03 0001 c2d2a86c4e59dff1707fb5eb50aa1d96c40912180e99c81759510851ffe4e922
          0000000000000029 101112131415161718191a1b1c1d1e1f
          493e82fc74464a59268817623d2053c5eb8e2cc4a988b4fee179ec6b010d531d
HELLO_R = 02 03 0004 c8e0c7e51c5edc1fcb15cf9bebf85b10cced5fef695669a9d9a2128eac2e8cf3
          0000000000000011 303132333435363738393a3b3c3d3e3f
          605a725d2a4adfeeb1a29e17edd621c1b7593ee8cdbc44ac6c4ab6e2f805d23c
TH        = 08dfab0b4e6849ee17e19885a08e09ae430e863c75636e2750c52774cc425552
AUTH_I    = 7c85e54633efaa30879f92a9b147680429168b80333600f6ffc278ee81557aea
            9afcf8fce33fd3fb061bc94a1d36479f64e3db0f83d77d6507d95f5aa51fe90d
AUTH_R    = fad09e2eea17ad7b3bb9309aba26e524dea0d958b694c1974cb88113c2003600
            8470eeca99562d7368aac53dc0ea9b96d0f43412333ea1a8cc3ab9dafb8aaa0d
dh        = c6dea8dd115ef27b7e0953539b2b19e59b7abf3ffd57985ec76de86ec31d1b42
k_i2r     = 52a31969bcdefc6ce2f3e6e5ab1ad2d6c547fae946d6d9a55e40d71f2efeffb9
k_r2i     = 138a2e58fbcd21514dda8485d4f3347f85735f6cca375030b0e99806b4b21851
CONFIRM_I = 5bfbc479c0164a0121a958dcccb2b6be0a1912a93799480374218988a53f8c7c
CONFIRM_R = 1cd27729161cbe3910a48de843fdf56d18374ed2359ffaa4d8494544d4af4be6
Link_Session_ID = 081252f8154931b84c800214f74379b2

Misma entrada con Boot_Counter de A = 42:  Link_Session_ID = a601c20e10a37b0286458042fcf65fc9
```

| Comprobación | Resultado |
| --- | --- |
| AUTH\_I y AUTH\_R verifican sobre TH | Sí |
| AUTH\_I presentada como AUTH\_R | Rechazada |
| Reinicio de A con el mismo nonce y la misma efímera, arranque 41 → 42 | Identificador distinto |
| Sesión nueva con otro nonce | Identificador distinto |
| Otro puerto de A | Identificador distinto |
| `Switch_ID` del respondedor sustituido en el HELLO\_R que ve A | A rechaza AUTH\_R: B firmó otro TH |
| M presenta la AUTH\_R de B como propia | Rechazada |
| Ambos extremos obtienen el mismo `dh` | Sí |

Todos los identificadores de enlace usados en las cadenas de esta ronda se derivan con este procedimiento.

### Riesgos pendientes

- Es un handshake propuesto por mí, no el de 3.3.3, y no tiene análisis formal. Su estructura (ambos firman un transcript con las dos identidades y las dos efímeras) es conocida, pero eso no sustituye a un análisis.
- Los certificados no entran en TH. La validez y la revocación del certificado se comprueban aparte; si se quiere ligar la sesión a un certificado concreto, hay que añadir su hash a K-HELLO.
- Un extremo cuyo generador aleatorio sea predecible pierde la confidencialidad de la sesión aunque el identificador no se repita.
- Si los dos extremos reinician sin incrementar `Boot_Counter` y ambos repiten aleatoriedad, el identificador y las claves se repiten. Depende de que el contador persistente funcione.
- Un tercero sigue sin poder comprobar que un identificador corresponde a un handshake que ocurrió.

## Ronda 3 · Sondas de pérdida: análisis del acuse

La longitud de 64 bits no era el punto débil del acuse XOR. El punto débil era otro: el receptor tiene la clave del enlace y puede descifrar una trama dañada sin verificar su tag, recuperar el nonce y acusarla como recibida. Lo he ejecutado y funciona. El acuse XOR de la segunda ronda queda retirado.

Lo que sigue es análisis y cálculo bajo supuestos explícitos. No es una demostración de seguridad.

### Análisis del acuse XOR de 64 bits

Supuestos: nonces uniformes e independientes; una sonda perdida no da ninguna información al receptor; un solo acuse aceptado por ventana; el cifrado del enlace autentica el acuse.

| Cuestión | Resultado |
| --- | --- |
| Falsificación por intento | 2⁻⁶⁴ ≈ 5,4 × 10⁻²⁰. Para declarar una o varias sondas no recibidas hay que acertar el XOR de nonces desconocidos, que es uniforme |
| Riesgo acumulado | Un intento por ventana, 12,3 millones de ventanas al año por enlace: 6,7 × 10⁻¹³ al año. Diez años y 10 000 enlaces: 6,7 × 10⁻⁸. Para un 50 % hacen falta 1,3 × 10¹⁹ intentos |
| Intentos repetidos | Si se admitieran q acuses por ventana, el riesgo se multiplica por q. De ahí la regla de un solo acuse por ventana. Cada intento fallido es visible: genera alarma |
| Replay | Un acuse lleva `First_Probe_ID`, que no se repite en la sesión. El XOR no liga la sesión de enlace: tras un reinicio con identificadores repetidos, un acuse antiguo podría coincidir si también se repitieran los nonces |
| Reordenamiento | Sin efecto: el mapa de bits se indexa por `Probe_ID`. Una sonda que llega después del acuse cuenta como perdida |
| Colisión de nonce | Dos nonces iguales en una ventana de 256: 1,8 × 10⁻¹⁵ por ventana, 2,2 × 10⁻⁸ al año. Efecto: esas dos sondas se cancelan en el XOR |
| Manipulación del mapa de bits | Declarar menos de lo recibido siempre es posible y solo encarece el enlace. Declarar más exige nonces desconocidos |
| **Supuesto que no se cumple** | “Una sonda perdida no da información” es falso para una trama que llega con errores. ChaCha20 es un cifrado de flujo: descifrando sin comprobar el tag, los bits no dañados salen correctos |

Ataque ejecutado: sonda de 256 bytes cifrada con la clave de enlace del vector anterior; un bit alterado fuera del nonce. El descifrado autenticado la rechaza, es decir, es una trama perdida para un receptor honesto. El descifrado sin tag recupera el nonce íntegro y el acuse XOR falso se acepta.

### Especificación: acuse v2

```
Sonda:  payload = Probe_ID (4) || relleno aleatorio hasta el tamaño de una trama de datos típica
Token_j = SHA-256( "KKUET-PROBE-v2" || 0x00 0x00 || Link_Session_ID || Probe_ID || payload completo )[0..7]

Acuse de la ventana que empieza en F (256 sondas):
    Bitmap (32 bytes) || Tag
    Tag = SHA-256( "KKUET-PACK-v2" || 0x00×3 || Link_Session_ID || F || Bitmap || Token de cada sonda marcada, en orden )[0..7]

El receptor envía el par (Bitmap, Tag) de cada ventana en 3 mensajes de acuse consecutivos.
El emisor:
    acepta el primer acuse que llegue para la ventana y no admite otro
    Tag incorrecto            → 256 sondas perdidas, alarma
    ningún acuse tras 3 envíos → 256 sondas perdidas
    Tag correcto               → perdidas = 256 − bits a 1
Cada extremo sondea su propia dirección de transmisión.
```

Qué cambia: el token depende de todos los bytes de la trama, así que un bit erróneo en cualquier parte lo cambia; el tag liga la sesión de enlace, la ventana y el mapa de bits.

### Separación de ida y vuelta

La pérdida de X→Y la mide X con sus sondas; la de Y→X la mide Y con las suyas. El único cruce es la pérdida del acuse en el camino de vuelta, que la triple copia reduce de p a p³.

| Pérdida real de ida | Pérdida de vuelta | Copias del acuse | Pérdida estimada por el emisor |
| --- | --- | --- | --- |
| 0,2 % | 5 % | 1 | 4,61 % |
| 0,2 % | 5 % | 3 | 0,196 % |
| 0,2 % | 0 % | 3 | 0,196 % |
| 0 % | 5 % | 3 | 0 % |

Simulación de 4000 ventanas con pérdidas independientes. El sesgo teórico con 3 copias y un 5 % de pérdida de vuelta es 0,0125 %. Las pérdidas reales llegan en ráfagas, y tres acuses consecutivos pueden caer en la misma ráfaga: la simulación no lo modela.

### ¿Conviene pasar a 128 bits?

En el acuse v2 el token no viaja, se deriva; alargar el tag de 8 a 16 bytes cuesta 8 bytes por cada 256 sondas. El coste es despreciable y la ganancia también: con un intento por ventana y fallo visible, 2⁻⁶⁴ ya deja el riesgo acumulado en 10⁻⁷ para una red grande durante diez años. El riesgo real está en los dos puntos de abajo, que no dependen de la longitud. Los vectores de este documento usan 8 bytes; pasar a 16 es un cambio de parámetro sin contraindicación.

### Vectores (ejecutados)

```
Token de la sonda 1000, trama íntegra        = 6c0588ba80e7e419
Token calculado desde la trama con 1 bit mal  = 29378d76ac258309      → no coincide
Tag del acuse honesto, ventana 2000, 251 de 256 = d0cb11184eb3fb6a
```

| Caso | Resultado |
| --- | --- |
| Acuse honesto, 251 de 256 | Aceptado |
| Declara las 256 con el tag honesto | Rechazado |
| Declara las 256 e inventa los 5 tokens que faltan | Rechazado |
| Declara una sonda menos de las recibidas | Aceptado: solo encarece |
| El mismo acuse en otra ventana | Rechazado |
| El mismo acuse en otra sesión de enlace | Rechazado |

### Riesgos pendientes

- Corrección por fuerza bruta: el receptor puede probar a invertir bits y usar el tag Poly1305 como oráculo. Con 1 bit erróneo en 256 bytes lo he hecho en 805 intentos. Con 2 bits son 2,1 × 10⁶ candidatos; con 4, 7,3 × 10¹¹; con 8, 7,6 × 10²¹. El acuse v2 solo es sólido para tramas con muchos bits erróneos, que es lo habitual cuando el FEC no puede corregir, pero no está garantizado.
- El receptor distingue las sondas tras descifrarlas y puede tratarlas mejor que al tráfico. Las sondas miden lo que el enlace entrega, no lo que el nodo hace después.
- Resolución: sigue sin verse nada por debajo de una pérdida del 0,1 % aproximado en plazos útiles.
- Tres copias del acuse triplican su tráfico, y las ráfagas rompen el supuesto de independencia.
- Dos extremos coludidos acusan lo que quieran.

## Ronda 3 · Identificadores y estado persistente

La propuesta usa una sola escritura en el TPM por arranque: el incremento de `Boot_Counter`. El agotamiento de secuencia y el estado por destino no escriben en el TPM. El precio es un caso de rollback que no se detecta, descrito abajo.

### Receiver\_Session\_ID: 32 bits frente a 64

Se mantiene en 32 bits. El identificador lo elige el receptor, que conoce su propia tabla: la unicidad entre sesiones activas se garantiza comprobando, no confiando en el azar.

| Sesiones activas | Colisión si se eligiera al azar sin comprobar, 32 bits | Ídem, 64 bits |
| --- | --- | --- |
| 100 | 1,2 × 10⁻⁶ | 2,7 × 10⁻¹⁶ |
| 1000 | 1,2 × 10⁻⁴ | 2,7 × 10⁻¹⁴ |
| 10 000 | 1,2 % | 2,7 × 10⁻¹² |
| 65 536 | 39 % | 1,2 × 10⁻¹⁰ |

```
asignar():
    repetir: v = 32 bits aleatorios
    hasta que v ≠ 0, v no esté en uso y v no esté en cuarentena
cerrar(v): pasa a cuarentena hasta que caduque cualquier datagrama en tránsito de esa sesión
```

Ejecutado: 200 000 asignaciones seguidas, 0 duplicados, 3 reintentos.

Qué no aporta pasar a 64 bits: un atacante que adivina un identificador solo consigue que se verifique un tag, que falla. Un identificador reutilizado tras un reinicio apunta a claves nuevas, y los datagramas antiguos fallan igual. Costaría 4 bytes por datagrama sin cerrar ningún ataque.

### Claves y nonces tras un reinicio

- Las claves de sesión, de enlace y E2E, viven solo en memoria volátil. Queda prohibido guardarlas. Tras un reinicio no hay clave que reutilizar, y los contadores empiezan en 0 bajo claves nuevas.
- El peligro real es que el generador aleatorio repita una efímera tras el reinicio. En Noise IK, el primer mensaje se cifra con claves que dependen solo de la efímera del iniciador y la estática del respondedor: efímera repetida significa nonce repetido.
- Regla, extensión KKUET: la efímera privada no es la salida directa del generador.

```
efímera = SHA-256( "KKUET-EPH-v1" || 0x00×4 || 32 bytes del generador || Boot_Counter (4) || Eph_Index (8) )
Eph_Index: contador en memoria, empieza en 0 en cada arranque y sube con cada efímera
```

Ejecutado con la misma salida del generador (32 ceros): arranque 41, arranque 42 y arranque 41 con índice 1 dan tres efímeras distintas. Esto garantiza que no se repitan; no las hace secretas si el generador es predecible.

### Época sin escrituras por agotamiento

```
Target_Epoch_ID (64 bits) = Boot_Counter (32 bits altos) || Wrap_Counter (32 bits bajos)

Boot_Counter: contador monotónico en la NV del TPM. Se incrementa una vez, al arrancar, antes de anunciar nada.
Wrap_Counter: en memoria. Empieza en 0 en cada arranque. Sube en 1 cuando Route_SeqNo pasa de 65535 a 1.
```

Ejecutado: (41, 0) < (41, 1) < (41, 4 000 000) < (42, 0). Un reinicio siempre produce una época mayor que cualquier vuelta anterior. La secuencia no se guarda nunca. Los agotamientos forzados cada 11,4 días ya no cuestan escrituras.

Esto cambia la derivación de la época respecto a 3.3.3, donde entiendo que es directamente el contador del TPM. Es una propuesta.

### Época por destino en el receptor

Cierra el riesgo de la segunda ronda (receptor reiniciado que acepta épocas superadas), sin TPM:

```
Fichero en flash ordinaria:
    "KKST" || Boot_Counter (4) || Write_Index (4) || N (4) || N × ( Target_Switch_ID (32) || época máxima vista (8) ) || HMAC-SHA256 (32)
    clave del HMAC: sellada por el TPM (leerla no escribe en la NV)

Escritura: solo cuando cambia la época de algún destino, agrupando cambios, como mucho una vez por minuto.
           Además, una escritura obligatoria al terminar el arranque, con el Boot_Counter ya incrementado.
Carga al arrancar, ANTES de incrementar Boot_Counter:
    sin fichero, o HMAC incorrecto                    → arranque en frío
    Boot_Counter del fichero ≠ Boot_Counter del TPM   → arranque en frío (rollback o apagado antes de la escritura obligatoria)
    en otro caso: cargar; R13 se aplica desde el primer anuncio
Arranque en frío: alarma, y el nodo se comporta como en la segunda ronda (acepta la primera época que ve de cada destino).
```

Ritmo de escritura en flash: la época de un destino cambia cuando ese destino reinicia o agota su secuencia, es decir, como mucho una vez cada 11,4 días por destino bajo ataque.

Pruebas ejecutadas, con la clave sellada sustituida por un marcador:

| Caso | Resultado |
| --- | --- |
| Fichero del último arranque, coincide con el TPM | Cargado, 2 destinos |
| Un bit alterado | Arranque en frío: HMAC incorrecto |
| Fichero de un arranque anterior (rollback) | Arranque en frío: detectado |
| Sin fichero | Arranque en frío |
| Rollback a una escritura anterior del mismo arranque | **Cargado.** No se detecta. Riesgo abierto |

### Riesgos pendientes

- Rollback dentro del mismo periodo de arranque: quien pueda reescribir la flash restaura una versión anterior válida y borra las épocas aprendidas desde entonces. Detectarlo exige una escritura en el TPM por cada escritura del fichero, que es lo que se quería evitar. Decisión de compromiso.
- Un apagado brusco antes de la escritura obligatoria provoca un arranque en frío legítimo. Un atacante que corte la alimentación en ese instante fuerza el modo degradado.
- Si el TPM no incrementa `Boot_Counter` (fallo o sustitución del chip), se repiten épocas, identificadores de enlace y efímeras a la vez. Todo el esquema descansa en ese contador.
- No he comprobado en ningún TPM real la resistencia de escritura de la NV, ni el coste de sellar y abrir la clave. No doy cifras.
- Un nodo que arranca muchas veces por un fallo en bucle gasta una escritura por arranque. Hace falta un límite de frecuencia de reinicios.
- El `Wrap_Counter` en memoria hace que un origen que reinicia vuelva a secuencia 1 con época nueva: todos los receptores descartan su estado de aristas para ese destino.
