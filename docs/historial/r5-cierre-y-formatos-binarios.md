# KKUET R5 — Cierre de la ronda 4 y formatos binarios

29 dic 2026

## 1. Resumen y estado de cierre de la ronda 4

La ronda 5 corrige el defecto de los testigos, acota DEGRADED, extiende el desafío de frescura a todos los bloques, formaliza el compromiso de la semilla y define los dos formatos binarios pendientes: KKUET\_CERT y la trama cifrada por salto. La ronda 4 no puede darse por cerrada del todo: quedan mensajes de control sin envoltorio binario y todo lo físico sigue simulado.

| Punto del ingeniero jefe | Estado | Sección |
| --- | --- | --- |
| Anclas TPM: 24 h, anclas inmediatas, umbral, ventana residual | Especificado y probado en lógica | 2.1 |
| Testigos: cuatro, quórum de tres, modelo de fallos | Especificado | 2.2 |
| Recibo firmado por el testigo | Especificado y probado con firmas reales | 3 |
| Sin ACK positivo de lo no almacenado | Corregido; defecto reproducido en GB-02 | 3 |
| Recuperación ante pérdida, partición, reinicio y discrepancia | Especificado y probado en lógica | 3 |
| Política DEGRADED y cinco conceptos de entropía | Especificado; estimación real pendiente | 4 |
| Frescura de todos los bloques | Especificado y probado con firmas reales; ventana de 36 s explícita | 5 |
| Compromiso y revelación de la semilla | Especificado y probado en lógica; filtración no detectable | 6 |
| KKUET\_CERT | Formato completo, 16 pruebas, vectores | 7 |
| Cifrado por salto | Formato completo, 18 pruebas, vectores | 8 |
| Interfaz reservada para distancia física | Cuatro bytes en K-HELLO v2 | 2.3, 8.1 |

Cambios que invalidan valores anteriores: el handshake de enlace pasa a la versión 2, con otro K-HELLO, otro hash y otro identificador de sesión; el checkpoint pasa a la versión 2 con el conjunto de testigos. Los vectores de enlace de las rondas 3 y 4 dejan de ser válidos como formato, aunque sus reglas se mantienen.

El principio de las vecinas en la ventana se completa en esta ronda: ya no basta con que la vecina haya visto algo, tiene que firmar lo que vio. Y aparece su límite: una firma dice que lo vio, no que lo siga recordando.

## 2. Decisiones adoptadas

Las cuatro decisiones del ingeniero jefe quedan incorporadas así.

### 2.1 Anclas TPM

| Parámetro | Valor del prototipo | Regla |
| --- | --- | --- |
| `T_ANCHOR` | 24 h | Si hubo algún cambio de estado desde la última ancla, se ancla al cumplirse |
| `N_ANCHOR` | 64 escrituras | Se ancla al llegar a 64 escrituras del fichero desde la última ancla |
| Cambio crítico | Ancla inmediata | Versión de la lista de revocación; conjunto de testigos; evidencia de equivocación registrada; ancla de confianza |
| `T_ANCHOR_MIN` | 10 min | Separación mínima entre anclas. Un ancla pedida antes queda pendiente y se ejecuta al cumplirse |

Ventana residual de rollback sin testigos, que no es una garantía sino el límite del prototipo:

- Cambio no crítico: hasta 24 h o 63 escrituras, lo que ocurra antes.
- Cambio crítico: cero; hasta 10 min si hubo otra ancla en los 10 min anteriores.
- Máximo de escrituras NV por anclas: 144 al día, aunque un atacante provoque cambios críticos sin parar (GA-04: 100 cambios críticos en una hora producen 7 anclas).

| Prueba | Situación | Anclas |
| --- | --- | --- |
| GA-01, GA-02 | 63 escrituras; llega la 64 | 0; 1 |
| GA-03 | Cambio crítico | 1 |
| GA-04 | 100 cambios críticos en 1 h | 7 |
| GA-05 | Un cambio y pasan 24 h | 0 antes; 1 al cumplirse |
| GA-06 | 10 días sin cambios | 0 |

### 2.2 Modelo de fallos de los testigos

| Elemento | Definición |
| --- | --- |
| Conjunto | n = 4 testigos por switch, fijados en la configuración y resumidos en `Witness_Set_Hash` |
| Fallos tolerados | Hasta f = 1 testigo bizantino. El resto puede caerse y volver, con su almacenamiento intacto |
| Quórum | q = 3, tanto para confirmar una escritura como para validar una carga |
| Condición de seguridad | 2q − n ≥ f + 1. Con 3 recibos al escribir y 3 respuestas al cargar, al menos 2 testigos están en ambos grupos y al menos 1 es honesto |
| Condición de disponibilidad | Al menos 3 de los 4 testigos alcanzables y honestos |
| Fuera del modelo | Dos o más bizantinos; pérdida de almacenamiento de testigos honestos; switch con menos de 4 vecinos |

### 2.3 Distancia física

No se desarrolla PHY propio. Las marcas de tiempo son telemetría y alarma frente a la línea base; no prueban distancia. La interfaz queda reservada en K-HELLO v2 (sección 8): cuatro bytes finales, hoy obligatoriamente a cero, que una versión futura usará como tipo y longitud de una atestación física. Al estar dentro del hash del handshake, cualquier uso futuro cambia el identificador de sesión y no puede confundirse con el actual.

### 2.4 Documentación

No se consolida. Este documento añade las correcciones y los dos formatos binarios. Las rondas 1 a 4 siguen en sus documentos.

## 3. Testigos: recibos firmados

Cada testigo firma con su propia clave un recibo que nombra el checkpoint exacto, y solo lo firma después de guardarlo. Ante un checkpoint antiguo ya no hay respuesta positiva. El defecto señalado era real y está reproducido en GB-02: el testigo de la ronda 4 devolvía `ack` ante la escritura 1 teniendo guardada la 2.

Un recibo prueba que la clave del testigo firmó la aceptación. No prueba que el dato siga en su flash. Lo que añade es responsabilidad: un testigo que firma y no guarda queda contradicho por su propia firma.

### Formatos

Checkpoint v2, 124 bytes, firmado por el switch observado:

| Desplazamiento | Longitud | Campo |
| --- | --- | --- |
| 0 | 16 | `KKUET-CKPT-v2` y tres bytes a cero |
| 16 | 32 | `Switch_ID` |
| 48 | 4 | `Boot_Counter` |
| 52 | 4 | `Write_Index` |
| 56 | 4 | `Anchor_ID` (el contador ancla del TPM) |
| 60 | 32 | `State_Chain_Hash` |
| 92 | 32 | `Witness_Set_Hash` |

```
Witness_Set_Hash = SHA-256( "KKUET-WSET-v1" || 0x00×3 || n (1) || f (1) || Witness_ID de cada testigo, ordenados byte a byte )
Checkpoint_ID    = SHA-256( "KKUET-CKID-v1" || 0x00×3 || checkpoint de 124 bytes )[0..15]
```

Recibo, 237 bytes, firmado por el testigo:

| Desplazamiento | Longitud | Campo |
| --- | --- | --- |
| 0 | 16 | `KKUET-WRCPT-v1` y dos bytes a cero |
| 16 | 32 | `Switch_ID` observado |
| 48 | 32 | `Witness_ID` |
| 80 | 12 | `Boot_Counter`, `Write_Index`, `Anchor_ID` |
| 92 | 32 | `State_Chain_Hash` |
| 124 | 32 | `Witness_Set_Hash` |
| 156 | 16 | `Checkpoint_ID` |
| 172 | 1 | `Status` |
| 173 | 64 | Ed25519 del testigo sobre los bytes 0 a 172 |

| Status | Significado | A qué checkpoint se refieren los campos |
| --- | --- | --- |
| 1 STORED | Guardado de forma duradera. Único estado que cuenta como recibo | Al recibido |
| 2 SUPERSEDED | Tengo uno posterior; el recibido no se guarda | Al que tengo guardado |
| 3 EQUIVOCATION | Mismo índice, otro contenido. Guardo ambos como evidencia | Al que tenía guardado |
| 4 NOT\_IN\_SET | El conjunto declarado no coincide o no me incluye | Al recibido |

### Reglas

```
Testigo, al recibir (checkpoint, firma, n, f, lista de testigos):
    firma del switch incorrecta (verificación estricta)              → no responder
    Witness_Set_Hash no coincide con la lista, o no estoy en ella    → recibo con Status 4
    tengo uno con (Boot, Write_Index) mayor                          → recibo con Status 2 sobre el mío
    mismo índice y contenido distinto                                → guardar ambos; Status 3
    idéntico al que tengo                                            → Status 1 (ya está guardado)
    en otro caso: ESCRIBIR en flash y confirmar la escritura; DESPUÉS firmar Status 1

Switch:
    un recibo vale si: 237 bytes, firmante en el conjunto, firma estricta correcta, todos los campos
                       iguales a los del checkpoint, Checkpoint_ID correcto y Status = 1
    escritura confirmada con recibos válidos de q testigos distintos
    enviar a todos los testigos el certificado de confirmación: la lista de recibos válidos
    cada testigo guarda ese certificado junto al checkpoint

Consulta al cargar: K-WQRY( Switch_ID, Nonce de 16 bytes )
Respuesta (185 bytes), firmada por el testigo:
    "KKUET-WRSP-v1" || 0x00×3 || Switch_ID || Witness_ID || Nonce || Has (1) || Checkpoint_ID (16) || Boot (4) || Write_Index (4) || firma
    más el checkpoint, la firma del switch y el certificado de confirmación guardados
```

Veredicto de carga, sobre las respuestas con firma y nonce correctos:

| Condición | Veredicto |
| --- | --- |
| Algún testigo guarda un (Boot, Write\_Index) mayor que el local | ROLLBACK DETECTADO |
| Al menos q respuestas válidas y ninguna mayor | CONFIRMADO |
| Menos de q respuestas | PROVISIONAL |
| Un testigo responde con menos de lo que dice un recibo suyo guardado por otro | Se añade TESTIGO INCONSISTENTE con su nombre |

### Recuperación

| Situación | Comportamiento |
| --- | --- |
| Un testigo pierde su almacenamiento | Cuenta como respuesta (“no tengo nada”). El estado se confirma con los demás. Queda marcado inconsistente: el protocolo no distingue pérdida de datos de mentira (GB-11) |
| Partición | PROVISIONAL; se reintenta al recuperar testigos (GB-12) |
| Testigo caído durante una escritura | Conserva la anterior. No es discrepancia: su respuesta es válida y menor (GB-13) |
| Reinicio simultáneo | Cada testigo recarga su flash. Nadie espera a nadie: PROVISIONAL no bloquea el arranque |
| Dos checkpoints distintos con el mismo índice | Equivocación del switch. Alarma; el switch pasa a FRÍO y requiere intervención: su clave o su software están comprometidos |
| Cambio del conjunto de testigos | Es un cambio crítico: ancla TPM inmediata. El checkpoint con el conjunto nuevo necesita q recibos del conjunto nuevo. No se exige el conjunto antiguo, que puede haber desaparecido; el ancla cubre la transición |

### Pruebas ejecutadas

Vector: `Witness_Set_Hash` = `c39b0a4361e928a29ae78504580040de36dc282ed63f5a8f930b173ced20ad22`; `Checkpoint_ID` de la escritura 3 = `408f0131f5383822c4b29e18d9567cda`. Checkpoint, firma y recibo completos en el JSON.

| Prueba | Situación | Resultado |
| --- | --- | --- |
| GB-01 | 4 testigos honestos | 4 recibos válidos; confirmado |
| GB-02 | Código de la ronda 4 ante un checkpoint antiguo | `ack` sin almacenar: defecto confirmado |
| GB-03 | Lo mismo con el código nuevo | Status 2 referido a la escritura 3; no vale como recibo de la 1 |
| GB-04 | Recibo de la escritura 2 presentado para la 3 | Inválido |
| GB-05 | Recibo firmado por quien no es testigo | Inválido |
| GB-06 | El switch sustituye la firma del recibo por la suya | Inválido |
| GB-07 | Checkpoint con otro conjunto de testigos | Status 4 |
| GB-08 | Mismo índice, otro contenido | Status 3; evidencia guardada |
| GB-09 | Un testigo mudo; dos mudos | Confirmado; no confirmado |
| GB-10 | Un testigo firma recibos y no guarda; rollback | Rollback detectado y testigo C señalado |
| GB-11 | Uno y luego dos testigos pierden su flash | Confirmado; ambos señalados |
| GB-12, GB-13 | Partición; testigo rezagado | PROVISIONAL; CONFIRMADO |
| GB-14 | Tres testigos firman y descartan; el honesto está caído; rollback | **CONFIRMADO, erróneamente.** Fuera del modelo |
| GB-15 | El honesto vuelve | Rollback detectado; los tres señalados |

### Coste y límites

- Por escritura: un checkpoint de 188 bytes con firma a cada testigo, 4 recibos de 237 bytes de vuelta, y un certificado de 3 o 4 recibos a cada testigo. Unas 5 firmas y unas 20 verificaciones estrictas en total. No está medido.
- La señal de testigo inconsistente solo aparece si otro testigo honesto conserva el certificado de confirmación.
- “Escribir antes de firmar” es una regla que el protocolo no puede comprobar desde fuera.

## 4. Entropía: crédito por fuente y política DEGRADED

Cada fuente debe poder entregar por sí sola 256 bits de entropía estimada en cada lectura, y el estado DEGRADED pasa a tener plazo: una hora con una sola fuente, y después FAIL. Una fuente no se declara suficiente porque la otra haya fallado; se tolera durante un tiempo acotado porque ya estaba dimensionada para bastar sola, y se deja de tolerar porque sin la segunda no hay defensa si la primera está comprometida.

### Cinco cosas distintas

| Concepto | Qué es | Quién lo establece | Estado en este trabajo |
| --- | --- | --- | --- |
| Prueba de salud | Detección en marcha de fallos groseros: atasco, sesgo fuerte, lectura corta | El nodo, en cada lectura | Implementada y probada con fuentes simuladas |
| Estimación de entropía | Cuántos bits impredecibles da cada byte de la fuente | Un análisis fuera de línea de muestras del dispositivo real, según SP 800-90B | **No hecha.** Los valores usados son declarados |
| Independencia | Que conocer una fuente no ayude a predecir la otra | El diseño del hardware: fuentes físicas, alimentaciones y caminos distintos | No demostrable por software (GC-08) |
| Compromiso | Una fuente cuyo fabricante o atacante conoce su salida | Nadie puede descartarlo desde dentro | Mitigado solo por tener dos fuentes de orígenes distintos |
| Requisito de producción | Las condiciones para desplegar | La especificación | Listados abajo |

### Especificación

```
Por fuente X:  h_X = entropía mínima estimada, en bits por byte (resultado de SP 800-90B sobre el dispositivo real)
Lectura:       N_X = max( 1024, techo( 2 × 256 / h_X ) ) bytes           # margen de 2
Admisión:      N_X ≤ 4096, es decir h_X ≥ 0,125 bits por byte. Por debajo, la fuente no se admite
Salud:         corte de repetición = 1 + techo( 20 / h_X );  corte de proporción calculado con h_X
Correlación:   si más de 1/16 de los bytes de A y B coinciden en posición → fallo (lo esperado es 1/256)

Instanciar:  ambas fuentes pasan salud y correlación. Nunca con una sola.
Resembrar:
    pasan las dos                 → OK; se anula el plazo
    pasa una                      → resembrar con ella; DEGRADED; plazo = primer fallo + 3600 s
    DEGRADED y se cumple el plazo → FAIL
    no pasa ninguna               → FAIL
```

Justificación de permitir una sola fuente en una resiembra: el generador ya contiene la entropía de ambas desde la instanciación, y la fuente superviviente aporta por diseño al menos 512 bits estimados por lectura. Lo que se pierde no es cantidad sino redundancia. Por eso el plazo, y por eso no se permite instanciar así.

Requisitos de producción:

- [ ] Estimación SP 800-90B de cada fuente en el hardware final, en todo el rango de temperatura y tensión.
- [ ] Justificación escrita de la independencia física de las dos fuentes.
- [ ] Dos fuentes de proveedores o principios físicos distintos.
- [ ] HMAC\_DRBG validado con vectores CAVP.

### Pruebas ejecutadas

| Prueba | Situación | Resultado |
| --- | --- | --- |
| GC-01 | Dos fuentes a 6 bits/byte declarados | OK |
| GC-02 | La fuente A cae en t = 100 | DEGRADED hasta t = 3700 |
| GC-03 | Sigue caída en t = 3699 y en t = 3700 | DEGRADED; FAIL |
| GC-04 | Vuelve antes del plazo | OK |
| GC-05 | Arranque con una fuente | FAIL |
| GC-06 | Fuente declarada a 0,1 bits/byte | FAIL: inadmisible |
| GC-07 | A y B idénticas | FAIL: correlacionadas |
| GC-08 | B = A XOR 0x55 | **OK.** Dependencia total no detectada |
| GC-09 | 5 bits reales por byte, 6 declarados | **OK.** Sobrestimación no detectada |
| GC-10 | Fuente declarada honestamente a 1 bit/byte | OK; lectura de 1024 bytes |
| GC-11 | Caen las dos | FAIL |

GC-08 y GC-09 son la razón de que las pruebas de salud no sustituyan ni a la estimación ni al argumento de independencia.

## 5. Frescura de todos los bloques de una ruta

El receptor desafía a todos los firmantes de la cadena, no solo al penúltimo. Cada firmante responde sobre su propia arista con una declaración firmada que cubre, mediante un árbol de Merkle, todos los desafíos recibidos en el último segundo: una firma por arista y segundo, sea cual sea el número de desafiantes.

Sigue sin ser frescura instantánea. Es una revalidación periódica con una obsolescencia máxima de 36 s.

### Por qué no bastaba la regla de la ronda 4

Con la regla anterior, cada bloque lo comprobaba el nodo situado dos saltos más abajo. Si ese nodo y su vecino estaban coludidos, un bloque obsoleto más arriba pasaba sin que el receptor final lo supiera. GD-02 lo reproduce: C y M coludidos, y la regla de la ronda 4 confirma una cadena cuyo bloque de B está superado.

### Especificación

```
Desafío (170 bytes), uno por cada bloque i de la cadena salvo el último:
    "KKUET-REVCHAL-v2" || Target (32) || Época (8) || Secuencia (2) || Signer_i (32) || Next_i (32) || Challenger (32) || Nonce (16)

Firmante: agrupa los desafíos sobre la misma (destino, época, secuencia, arista) recibidos en T_BATCH = 1 s
    hoja_j  = SHA-256( 0x00 || desafío_j )
    nodo    = SHA-256( 0x01 || izquierda || derecha );  un nodo sin pareja sube sin cambios
    Declaración (255 bytes) =
        "KKUET-REVBAT-v1" || 0x00 || bytes 16..121 del desafío (destino, época, secuencia, firmante, siguiente)
        || Status (1) || Block_Rev vigente (2) || SHA-256(SigInput vigente) (32) || Raíz (32) || Número de hojas (2)
        || Ed25519 del firmante sobre los 191 bytes anteriores
    a cada desafiante: la declaración y su camino de Merkle (lado y hash por nivel)

Receptor, por cada bloque:
    sin respuesta en T_CHAL = 5 s                                             → R20
    longitud, etiqueta o firma incorrectas; campos distintos de los del desafío;
        camino de más de 16 niveles; la hoja no reconstruye la raíz           → R21
    Status ≠ 0 o resumen distinto del bloque recibido                         → R19
    la ruta se confirma solo si TODOS los bloques pasan; se repite cada T_RECHECK = 30 s
```

### La ventana de 30 segundos

| Aspecto | Consecuencia |
| --- | --- |
| Obsolescencia máxima | `T_RECHECK` + `T_BATCH` + `T_CHAL` = 36 s desde que un firmante cambia hasta que el receptor retira la ruta |
| Qué puede pasar en ese tiempo | El tráfico sigue un coste antiguo: camino peor que el óptimo, o tráfico atraído hacia quien ocultó el cambio |
| Qué no puede pasar | Lectura del tráfico, que va cifrado extremo a extremo. Sí descarte o análisis de volumen |
| Repetición del ataque | Una vez conocida la revisión nueva, la antigua queda bloqueada por R16 en esa secuencia. Cada ocultación necesita un cambio legítimo nuevo que ocultar |
| Acortarla | Menos ventana, más desafíos: una ruta de k bloques cuesta k − 1 desafíos y verificaciones cada `T_RECHECK` |

### Pruebas ejecutadas

Topología A → B → C → M → D. B pasa de revisión 0 a revisión 1.

| Prueba | Situación | Resultado |
| --- | --- | --- |
| GD-01 | Ruta vigente | Aceptada; confirmada con 3 desafíos |
| GD-02 | C y M coludidos; regla de la ronda 4 | **Confirmada.** Defecto de alcance |
| GD-03 | El mismo ataque con desafío por salto | R19 en el bloque de B |
| GD-04 | M no reenvía el desafío dirigido a B | R20 |
| GD-05 | 8 desafíos al mismo firmante en un segundo | 1 firma, 8 respuestas válidas, camino de 3 hashes |
| GD-06 | Declaración presentada para un nonce fuera del lote | R21 |
| GD-07 | Declaración de otra arista | R21 |
| GD-08 | B, C y M mienten los tres | **Confirmada.** Riesgo abierto |
| GD-09 | B cambia en t = 5; nuevo desafío en t = 30 | Confirmada, y retirada después. Ventana declarada |

### Límites

- Si el firmante del bloque obsoleto miente, ningún desafío lo descubre (GD-08).
- Todos los desafíos viajan por el vecino. Si los descarta, la ruta se retira: puede negar el servicio, no falsear.
- El origen recibe desafíos de toda la red. El lote lo deja en una firma por segundo y arista, pero el volumen de desafíos entrantes y de caminos de Merkle salientes no está medido.
- En el código, “sin respuesta” es un valor nulo y no hay temporizadores.

## 6. Sondas: compromiso y revelación de la semilla

El emisor compromete la semilla antes de la ventana, el receptor declara qué recibió antes de conocerla, y solo entonces se revela. Con ese orden, ni el emisor puede elegir la muestra a posteriori ni el receptor puede ajustar su declaración a la muestra.

Una cosa sigue sin poder detectarse: si la semilla se filtra antes de tiempo a un receptor malicioso que calla, no queda rastro (GE-04).

### Fases

| Fase | Mensaje | Emisor conoce | Receptor conoce |
| --- | --- | --- | --- |
| 0. Antes de la ventana w | El emisor toma `Seed` (32 bytes) del DRBG | `Seed` | Nada |
| 1. Compromiso | COMMIT( w, C ), con C = SHA-256( `KKUET-SMPC-v1` ‖ 0x00×3 ‖ `Link_Session_ID` ‖ BE32(w) ‖ `Seed` ). Se envía tres veces durante la ventana w − 1 | `Seed`, C | C |
| 2. Ventana | 1024 tramas de tráfico normal | `Seed`; tokens de las muestreadas | C; el token de cada trama íntegra |
| 3. Cierre | CLOSED( w, Bitmap de 128 bytes ): un bit por trama, recibida íntegra o no | Además, la declaración completa del receptor | Sigue sin conocer `Seed` |
| 4. Revelación | REVEAL( w, `Seed` ), solo tras recibir CLOSED | — | `Seed`; comprueba que reproduce C |
| 5. Acuse | ACK( w, Tag de 16 bytes ) | Verifica | — |

```
Trama muestreada  ⇔  primer byte de HMAC-SHA256( Seed, BE64(Packet_Counter) ) < 16
Tag = HMAC-SHA256( k_ack, "KKUET-SACK-v2" || 0x00×3 || Link_Session_ID || BE32(w) || Seed || Bitmap de CLOSED
                   || token de cada trama declarada recibida Y muestreada, en orden de contador )[0..15]
El emisor recalcula el Tag con el Bitmap que recibió en CLOSED y sus propios tokens.
    coincide    → ventana verificada; pérdida = bits a 0 del Bitmap / 1024
    no coincide → ventana contada como perdida; alarma
```

Qué verifica el Tag: que el receptor tiene de verdad cada trama que declaró y que cayó en la muestra. Si declaró de más m tramas, cuela con probabilidad (15/16)ᵐ: 94 % para una, 52 % para 10, 4 % para 50, 0,16 % para 100. La garantía es estadística y solo es fuerte contra mentiras grandes.

### Detección de revelación anticipada

| Caso | Qué ocurre |
| --- | --- |
| REVEAL llega a un receptor honesto antes de que haya enviado CLOSED | Responde VOID; la ventana no cuenta para nadie (GE-03) |
| REVEAL no reproduce el compromiso | El receptor lo rechaza y da la alarma: el emisor intentó cambiar la muestra (GE-02) |
| La semilla se filtra a un receptor malicioso | **No detectable.** El emisor debe guardar la semilla solo en memoria y no emitirla antes de CLOSED |
| El receptor abusa de VOID para anular ventanas incómodas | Más de 2 VOID en 64 ventanas cuentan como ventanas perdidas (GE-11) |

### Pérdidas de mensajes y ventanas incompletas

| Situación | Tratamiento |
| --- | --- |
| Se pierden las tres copias de COMMIT | Ventana VOID, sin penalización (GE-06) |
| Se pierden las tres copias de CLOSED | Ventana contada como perdida; la semilla no se revela (GE-07) |
| Se pierden las tres copias de ACK | Ventana contada como perdida (GE-08) |
| El enlace se reinicia o cambia de sesión a mitad de ventana | VOID (GE-09) |
| El receptor calcula el ACK con otra declaración que la de CLOSED | Acuse inválido (GE-10) |

### Cuatro causas que no deben mezclarse

| Causa | Cómo aparece | Naturaleza |
| --- | --- | --- |
| Pérdida física | Tramas que el receptor declara incorregibles por FEC | Declaración del receptor, contrastada estadísticamente por el muestreo |
| Descarte por congestión | Contador propio del nodo, en su libro firmado | Declaración. No verificable |
| Descarte interno | Contador propio del nodo, en su libro firmado | Declaración. No verificable |
| Discrepancia de contabilidad | Lo que un extremo dice enviar no cuadra con lo que el otro dice recibir, o lo que un nodo recibe no cuadra con lo que reenvía, entrega y declara descartar | Hecho comprobable. Señala un enlace o un nodo, no una causa |

GE-12 separa las cuatro en un ejemplo: 200 tramas de descuadre en el enlace, 800 de pérdida física declarada, 500 de congestión, 300 internas y 1200 de descuadre interno del nodo.

### Pruebas ejecutadas

| Prueba | Situación | Resultado |
| --- | --- | --- |
| GE-01 | Ventana honesta con 2 % de pérdidas | Verificada; pérdida declarada igual a la real |
| GE-04 | Receptor que conoce la semilla de antemano y protege solo las muestreadas, con 10 % de pérdida real | **Las 20 ventanas se verifican.** Riesgo abierto |
| GE-05 | Receptor que declara de más 1, 10 y 50 tramas; 1500 ventanas por caso | No detectado en el 93,4 %, 53,9 % y 3,7 %; teórico 93,8 %, 52,4 % y 4,0 % |

El resto de pruebas GE están citadas en las tablas anteriores. Estas pruebas usan las claves y el identificador de enlace de la ronda 4; con el handshake v2 de la sección 8 cambian los valores, no las reglas.

## 7. KKUET\_CERT

KKUET\_CERT es un formato propio de longitud fija más extensiones: 226 bytes sin extensiones. No es X.509 ni es compatible con él. Todos los enteros van en big-endian y no hay campos opcionales fuera de las extensiones.

### Estructura

| Desplazamiento | Longitud | Campo | Regla |
| --- | --- | --- | --- |
| 0 | 4 | Magia | ASCII `KKC1` |
| 4 | 1 | Versión | 1 |
| 5 | 1 | Tipo | 1 = CA raíz, 2 = CA intermedia, 3 = switch |
| 6 | 2 | Flags | 0. Reservado |
| 8 | 8 | Número de serie | uint64, único por emisor |
| 16 | 32 | `Issuer_Key_ID` | SHA3-256 de la PK\_ID del emisor. En una raíz, igual a `Subject_ID` |
| 48 | 32 | `Subject_ID` | SHA3-256( PK\_ID ). En un switch es su `Switch_ID` |
| 80 | 32 | PK\_ID | Clave pública Ed25519 |
| 112 | 32 | PK\_DH | Clave pública X25519 estática. 32 ceros en certificados de CA |
| 144 | 8 | `Not_Before` | Segundos UTC desde 1970, uint64 |
| 152 | 8 | `Not_After` | Ídem. Debe ser ≥ `Not_Before` |
| 160 | 2 | `Ext_Len` | Longitud E de las extensiones, 0 a 1024 |
| 162 | E | Extensiones | Secuencia de TLV |
| 162 + E | 64 | Firma | Ed25519 del emisor |

```
Firma     = Ed25519.Sign( SK del emisor, "KKUET-CERT-v1" || 0x00×3 || bytes 0 .. 161+E del certificado )
Cert_Hash = SHA-256( "KKUET-CERTH-v1" || 0x00×2 || certificado completo, firma incluida )
Longitud total = 226 + E, exacta
```

Extensión: Tipo (1) ‖ Flags (1; bit 0 = crítica; resto 0) ‖ Longitud (2) ‖ Valor. Las extensiones van en orden estrictamente creciente de tipo, sin repetir.

| Tipo | Nombre | Valor | Dónde |
| --- | --- | --- | --- |
| 0x01 | `Allowed_Neighbors` | Lista de `Switch_ID` de 32 bytes: adyacencias autorizadas en la puesta en servicio | Solo tipo 3 |
| 0x02 | `Max_Path_Len` | 1 byte: cuántas CA intermedias pueden colgar | Solo tipos 1 y 2 |
| 0x04 | `Device_Info` | Texto UTF-8 libre | Cualquiera |
| Otro | Desconocida | Se ignora si no es crítica; rechazo si lo es | — |

### Validación

El primer fallo rechaza el certificado. C01 a C15 se aplican en ese orden. Después, por cada certificado desde el switch hacia la raíz: C16, C17, C20, C21, C19 y C22; al llegar a la raíz, C18 y C19.

| Código | Comprobación |
| --- | --- |
| C01 | Longitud ≥ 226, `Ext_Len` ≤ 1024 y longitud total = 226 + `Ext_Len` |
| C02 a C05 | Magia; versión = 1; tipo en {1, 2, 3}; flags = 0 |
| C06 a C09 | Extensiones: ninguna truncada; orden creciente sin repetir; flags de extensión ≤ 1; ninguna crítica desconocida |
| C10 | `Subject_ID` = SHA3-256( PK\_ID ) |
| C11 | PK\_ID con codificación canónica, en la curva, no de orden pequeño y sin componente de torsión (regla V3 de la ronda 2) |
| C12 | Tipo 3: PK\_DH distinta de cero. Tipos 1 y 2: PK\_DH a cero |
| C13 | `Not_Before` ≤ `Not_After` |
| C14 | Extensiones conocidas bien formadas y en un tipo de certificado permitido |
| C15 | El tipo es el esperado para el uso (3 en un handshake) |
| C16, C17 | Hora actual ≥ `Not_Before`; hora actual ≤ `Not_After`. Se aplica a cada certificado de la cadena |
| C18 | Una raíz es válida solo si es autoemitida y su `Subject_ID` está en el almacén local de confianza |
| C19 | Firma correcta con verificación estricta, bajo la PK\_ID del emisor |
| C20 | El emisor (el certificado cuyo `Subject_ID` = `Issuer_Key_ID`) está en la cadena presentada |
| C21 | El emisor es de tipo 1 o 2 |
| C22 | Como mucho dos emisores entre el switch y la raíz incluida: raíz, o raíz e intermedia |

### Vector

Raíz: clave privada Ed25519 de 32 bytes 0xCA. Intermedia: 32 bytes 0xCB. Validez: 2027-01-01 a 2028-01-01 UTC. Certificado del switch B, serie 1002, sin extensiones, 226 bytes:

```
4b4b4331 01 03 0000 00000000000003ea
6b27bb44fafffdea7edaa96b8593e69b9d137165930e5c6a082636ba736759c4      Issuer_Key_ID (intermedia)
c8e0c7e51c5edc1fcb15cf9bebf85b10cced5fef695669a9d9a2128eac2e8cf3      Subject_ID = Switch_ID de B
55154f42065ea5a1bea05463826be2684eb92df92c100027aabaae57ca554207      PK_ID
1373225c8862cf5164abe5201a25bfd91e591b730a6fd49b4d616cb21fcddc03      PK_DH
000000006b36ec80 000000006d182000 0000
7ccf6d946ca2c145fc5eb4dc4627a72a0236b1d98041c77fb76423dbf43ad78a
031cb60b0eff36413395700c7dcf7e314f02c467ec9be5ccb77b861dec33190b      Firma

Cert_Hash de B = c253675fb29e13cba74ea33066cb3dada65db8ffe17f5714712489086e2e3a93
Cert_Hash de A = e0e2d16874b2e26da0e0cf7638eca9027e8f91d7bb40316cfb8f8449f755763b   (324 bytes, con dos extensiones)
```

Raíz, intermedia y certificado de A completos en el JSON.

### Pruebas ejecutadas

| Prueba | Caso | Resultado |
| --- | --- | --- |
| GF-01 | Cadena válida para A y para B | OK |
| GF-02 | Un bit de `Not_Before` cambiado | C19 |
| GF-03, GF-04 | Emisor ausente; raíz ajena al almacén | C20; C18 |
| GF-05 | `Subject_ID` de B con la clave de A | C10 |
| GF-06 | Caducado; aún no válido | C17; C16 |
| GF-07, GF-08 | Extensión desconocida crítica; no crítica | C09; OK |
| GF-09 | Extensiones desordenadas | C07 |
| GF-10 | PK\_ID = punto identidad | C11 |
| GF-11 | Un switch firma un certificado para otro | C21 |
| GF-12 | Un byte menos; un byte más | C01 |
| GF-13 | Versión 2; flags 1 | C03; C05 |
| GF-14 | Switch sin PK\_DH | C12 |
| GF-15 | Dos intermedias | C22 |
| GF-16 | Firma calculada sin la etiqueta de dominio | C19 |

### Lo que este formato no resuelve

- **La hora.** C16 y C17 necesitan una hora fiable y el problema del reloj de la auditoría inicial sigue abierto. El código recibe la hora como parámetro.
- **La revocación.** No hay formato de lista de revocación. El número de serie y el identificador del emisor existen para ello.
- **Posesión de PK\_DH.** El certificado afirma que la PK\_DH es del sujeto porque la CA lo firma. Que la CA lo comprobó es un procedimiento de emisión, no una propiedad del formato.
- **`Max_Path_Len`** se analiza pero no se aplica: el límite efectivo es el fijo de C22.
- **`Allowed_Neighbors`** está definida en el formato, pero ninguna regla de encaminamiento la consulta todavía. Usarla sigue siendo una decisión pendiente.
- **Ed25519 en el TPM.** Si el chip no la implementa, la clave de identidad vive fuera del TPM.

## 8. Cifrado por salto

Cada trama entre dos switches vecinos lleva una cabecera de 12 bytes en claro y autenticada, y un cuerpo cifrado con ChaCha20-Poly1305 (RFC 8439) bajo una clave por dirección y por fase. Las claves salen del handshake de enlace v2, que incorpora el hash del certificado de cada extremo.

Este apartado no usa Noise. Todas las operaciones se especifican aquí. El handshake de enlace sigue siendo una propuesta mía, no el de KKUET 3.3.3, y sustituye al de la ronda 3: cambian K-HELLO, el hash del handshake y el identificador de sesión.

### 8.1 Handshake de enlace v2

K-HELLO v2, 128 bytes:

| Desplazamiento | Longitud | Campo |
| --- | --- | --- |
| 0 | 1 | Tipo: 0x01 iniciador, 0x02 respondedor |
| 1 | 1 | Versión: 0x04 |
| 2 | 2 | `Port_ID` del emisor |
| 4 | 32 | `Switch_ID` del emisor |
| 36 | 8 | `Boot_Counter` del emisor |
| 44 | 16 | `Session_Nonce`, del DRBG |
| 60 | 32 | Clave efímera X25519 pública |
| 92 | 32 | `Cert_Hash` del certificado del emisor |
| 124 | 4 | Reservado para atestación física. Cuatro bytes a cero |

El iniciador es el extremo con `Switch_ID` menor, comparado byte a byte.

```
Mensajes:  HELLO_I →   ← HELLO_R   CERT_I + cadena →   ← CERT_R + cadena   AUTH_I →   ← AUTH_R   CONFIRM_I →   ← CONFIRM_R

TH      = SHA-256( "KKUET-LINK-TH-v2" || HELLO_I || HELLO_R )                      # etiqueta de 16 bytes exactos
AUTH_I  = Ed25519.Sign( SK_ID del iniciador,  "KKUET-LINK-AU-I" || 0x00 || TH )
AUTH_R  = Ed25519.Sign( SK_ID del respondedor, "KKUET-LINK-AU-R" || 0x00 || TH )
dh      = X25519( efímera privada propia, efímera pública del otro )              # RFC 7748; abortar si son 32 ceros
PRK     = HMAC-SHA256( clave = TH, mensaje = dh )
clave(etiqueta) = HMAC-SHA256( clave = PRK, mensaje = etiqueta ASCII || 0x01 )     # 32 bytes

    k_enc_i2r = clave("KKUET-LINK enc i2r")      k_enc_r2i = clave("KKUET-LINK enc r2i")
    k_tok_i2r = clave("KKUET-LINK tok i2r")      k_tok_r2i = clave("KKUET-LINK tok r2i")
    k_ack_i2r = clave("KKUET-LINK ack i2r")      k_ack_r2i = clave("KKUET-LINK ack r2i")
    k_conf    = clave("KKUET-LINK confirm")

CONFIRM_I = HMAC-SHA256( k_conf, "I" || TH );   CONFIRM_R = HMAC-SHA256( k_conf, "R" || TH )
Link_Session_ID = SHA-256( "KKUET-LSID-v3" || 0x00×3 || TH )[0..15]
```

Comprobaciones de cada extremo sobre el otro, antes de enviar ninguna trama de datos:

| Código | Comprobación |
| --- | --- |
| L01 | El certificado presentado pasa la validación de la sección 7 como tipo 3 |
| L02 | `Cert_Hash` del K-HELLO = hash del certificado presentado |
| L03 | `Switch_ID` del K-HELLO = `Subject_ID` del certificado |
| L04 | Los cuatro bytes reservados son cero; versión 0x04; tipo correcto para el rol |
| L05 | AUTH verifica, con verificación estricta, bajo la PK\_ID del certificado y la etiqueta del rol |
| L06 | CONFIRM coincide, comparado en tiempo constante |

### 8.2 Trama

| Desplazamiento | Longitud | Campo |
| --- | --- | --- |
| 0 | 1 | `Frame_Type`: 0x10 datos, 0x11 control, 0x12 cambio de fase |
| 1 | 1 | `Key_Phase`: 0 a 254 |
| 2 | 2 | `Payload_Len`: longitud P del texto en claro, 0 a 65535 |
| 4 | 8 | `Packet_Counter`, uint64 big-endian |
| 12 | P | Texto cifrado |
| 12 + P | 16 | Tag Poly1305 |

```
AEAD   = ChaCha20-Poly1305 de RFC 8439 §2.8
Clave  = K[dirección][Key_Phase]
Nonce  = 0x00 0x00 0x00 0x00 || los 8 bytes de Packet_Counter tal como viajan      (12 bytes)
AAD    = los 12 bytes de cabecera
Longitud total = 28 + P
```

`Key_Phase` y la sesión sustituyen al `Link_Epoch` de 3.3.3. El nonce copia los bytes del contador sin cambiar su orden; es distinto del transporte E2E, donde Noise fija little-endian.

### 8.3 Contador, cambio de fase y renovación

```
K[d][0]     = k_enc_d
K[d][p + 1] = HMAC-SHA256( clave = K[d][p], mensaje = "KKUET-LINK rekey" || 0x01 )

Emisor:
    Packet_Counter empieza en 0 en cada fase y sube en 1 por trama; nunca se repite bajo una clave
    pasa a la fase siguiente antes de 2^48 tramas o de 3600 s, lo que ocurra antes, y borra la clave anterior
    antes de agotar la fase 254, o a las 24 h, ejecuta un handshake completo: sesión nueva, fase 0
Receptor:
    acepta la fase actual c
    acepta c + 1: calcula la clave siguiente; SOLO si el tag verifica, c pasa a c + 1
    acepta c − 1 durante 2 s tras el cambio, para tramas reordenadas; después borra esa clave
```

Las claves viven solo en memoria. El avance de fase es de un solo sentido: da secreto hacia atrás si se borran las claves viejas, pero no recupera de un compromiso; para eso está el handshake completo.

### 8.4 Orden de comprobación y errores

| Orden | Comprobación | Error |
| --- | --- | --- |
| 1 | Longitud ≥ 28 | E\_LEN |
| 2 | `Frame_Type` conocido | E\_TYPE |
| 3 | `Payload_Len` = longitud − 28 | E\_LEN |
| 4 | `Key_Phase` es c, c + 1 (≤ 254), o c − 1 dentro de los 2 s | E\_PHASE |
| 5 | `Packet_Counter` < 2⁴⁸ | E\_COUNTER\_LIMIT |
| 6 | Ventana anti-replay de 2048 de esa fase (la de la ronda 2): no antiguo, no duplicado | E\_REPLAY\_OLD, E\_REPLAY\_DUP |
| 7 | Tag | E\_TAG |
| 8 | Solo ahora: actualizar la ventana y, si procede, avanzar la fase | — |

Toda trama rechazada se descarta en silencio y suma en un contador por tipo de error. No se envía ningún mensaje de error en claro.

### 8.5 Vector

Entradas: A es iniciador; puertos 1 y 4; arranques 41 y 17; nonces `10…1f` y `30…3f`; efímeras privadas `80…9f` y `a0…bf`; certificados de la sección 7.

```
HELLO_I = 01 04 0001 c2d2a86c4e59dff1707fb5eb50aa1d96c40912180e99c81759510851ffe4e922 0000000000000029
          101112131415161718191a1b1c1d1e1f 493e82fc74464a59268817623d2053c5eb8e2cc4a988b4fee179ec6b010d531d
          e0e2d16874b2e26da0e0cf7638eca9027e8f91d7bb40316cfb8f8449f755763b 00000000
HELLO_R = 02 04 0004 c8e0c7e51c5edc1fcb15cf9bebf85b10cced5fef695669a9d9a2128eac2e8cf3 0000000000000011
          303132333435363738393a3b3c3d3e3f 605a725d2a4adfeeb1a29e17edd621c1b7593ee8cdbc44ac6c4ab6e2f805d23c
          c253675fb29e13cba74ea33066cb3dada65db8ffe17f5714712489086e2e3a93 00000000
TH        = 9962a590fcb66c3e0d498a994e65b09da44dc758e2be35ac6d470ebcabc2c86c
dh        = c6dea8dd115ef27b7e0953539b2b19e59b7abf3ffd57985ec76de86ec31d1b42
PRK       = 2dbe06b44f6f6dca036c7b8969f5ee013c4e0fc8e6abf56d34790ff672eaf34b
k_enc_i2r = e13aef32f56a9784aac72a5acf69b3e209ab7feddac073453cec1ae5a0339769
k_enc_r2i = e7dc7187c8249ad1f5d1a9fe1777bf8d658aeb214eb599e618708c46cee7c10c
k_conf    = 2ac6c4b971231286aed0a247ca5fffb7e5b332f33a709028cd910968247e4fe9
Link_Session_ID = 61b0c19ca2b4ba4169de947a86758c66
K[i2r][1] = 22793fca2c736afb0ea746706ce1695bfdfcdad490237fecd8c9dc51a5cc64da

Trama de datos, fase 0, contador 0, texto ASCII "KKUET hop frame 0" (17 bytes):
  10 00 0011 0000000000000000 a699f58c244d1aaccc094a77d00ec96d0c1a9cb5e5a5b2c379e5dc658ee52d5bba
Trama de datos, fase 1, contador 0, texto ASCII "KKUET hop frame, phase 1" (24 bytes):
  10 01 0018 0000000000000000 b49ac30181d341a5fed7929de53f190b6ab1f67ba8d740c756aef0bd7e9576abec98c980ca08946e
```

AUTH\_I, AUTH\_R y las claves de token y acuse están en el JSON.

### 8.6 Pruebas ejecutadas

| Prueba | Caso | Resultado |
| --- | --- | --- |
| GG-01 | Handshake completo, ambos sentidos | OK |
| GG-02 | Se presenta otro certificado válido del mismo switch, distinto del comprometido | L02 |
| GG-03 | K-HELLO con el identificador de B y certificado de M | L03 |
| GG-04 | AUTH\_I presentada como AUTH\_R | L05 |
| GG-05 | Certificado caducado | C17 |
| GG-06, GG-07 | Trama válida; la misma repetida | OK; E\_REPLAY\_DUP |
| GG-08 | Un bit cambiado en tipo, fase, longitud, contador y tag | E\_TAG, E\_TAG, E\_LEN, E\_TAG, E\_TAG |
| GG-09 | Tipo desconocido; un byte menos; un byte más | E\_TYPE; E\_LEN; E\_LEN |
| GG-10 | Clave de la otra dirección | E\_TAG |
| GG-11 | Contador 100 con máximo 5000 | E\_REPLAY\_OLD |
| GG-12 | Cambio a fase 1; trama de fase 0 un segundo después y tres después | OK; OK; E\_PHASE |
| GG-13 | Trama de fase 1 con tag falso | E\_TAG; la fase no avanza |
| GG-14 | Salto a fase 2 | E\_PHASE |
| GG-15 | Contador = 2⁴⁸ | E\_COUNTER\_LIMIT |
| GG-16 | Trama de la sesión anterior tras reiniciar A con la misma aleatoriedad | E\_TAG; identificador de sesión distinto |
| GG-17 | Trama de control vacía | OK; 28 bytes |
| GG-18 | El respondedor deriva el mismo secreto | Sí |

### 8.7 Límites

- Un solo contador por dirección. Con varias fibras en paralelo es un punto de contención en hardware; contadores por fibra exigirían añadir la fibra a la cabecera. No está decidido.
- A 148,8 millones de tramas por segundo, 2⁴⁸ tramas son 21,9 días: manda el límite de una hora.
- ChaCha20-Poly1305 a velocidad de línea en hardware sigue sin evaluar.
- Los formatos de los mensajes CERT y CONFIRM como tramas, y el contenido de las tramas de control, no están definidos: viajan como cuerpo de tramas 0x11 una vez hay claves, y antes de eso en claro.
- El handshake no tiene análisis formal. Los mensajes anteriores a AUTH no están protegidos contra inundación: cada K-HELLO recibido cuesta una operación X25519 y validar una cadena de certificados.

## 9. Pruebas, hallazgos abiertos y diferencias con el código

Las 87 pruebas nuevas dan lo que la especificación predice; en 5 de ellas predice que el ataque funciona. Las 80 de la ronda 4 se reejecutan al importar su script y su JSON se conserva sin cambios.

### Entrega

- `kkuet_vectors_r5.py` y `kkuet_vectors_r5.json`. Necesita `kkuet_vectors_r2.py`, `kkuet_vectors_r3.py` y `kkuet_vectors_r4.py` en el mismo directorio; tarda unos 30 s por la verificación estricta de Ed25519 en Python puro.
- Entorno: Python 3.13.18, `cryptography` 50.0.1 sobre OpenSSL 4.0.2, Linux x86\_64.
- Cada prueba lleva objetivo, estado inicial, ataque, esperado, obtenido, qué demuestra y qué no.
- El JSON incluye el historial de fallos en primera ejecución y la lista de pruebas de la ronda 4 que quedan sustituidas.

### Fallos en la primera ejecución de esta ronda

- **Error de código.** La verificación de la declaración por lotes buscaba la clave del firmante en el desplazamiento del campo siguiente. Seis pruebas del grupo GD daban R21. Lo detectaron las propias pruebas y está corregido; lo anoto porque el mismo error en un segundo equipo es verosímil y el vector de GD lo delata.
- **Predicción errónea.** En GB-11 no preví que un testigo honesto que pierde su flash queda señalado como inconsistente por su propio recibo. Es el comportamiento correcto, y tiene una consecuencia operativa: esa señal no distingue avería de mala fe.

### Hallazgos abiertos por severidad

| Severidad | Hallazgo | Evidencia | Por qué sigue abierto |
| --- | --- | --- | --- |
| CRITICAL | Fuente de entropía comprometida, dependiente de la otra, o sobrestimada | R4 G1-09; GC-08, GC-09 | No detectable por software. Exige estimación y argumento de independencia sobre hardware real |
| HIGH | Colusión de nodos certificados: enlace falso, revisión falsa, más de f testigos | GB-14, GD-08; rondas 2 a 4 | Sin solución criptográfica. Solo la limitaría aplicar `Allowed_Neighbors` |
| HIGH | La hora que usa la validación de certificados no es fiable | Sección 7 | El problema del reloj no se ha abordado en ninguna ronda |
| HIGH | No hay formato ni distribución de lista de revocación | Sección 7 | No abordado |
| HIGH | Rollback con el nodo aislado, dentro de la ventana entre anclas | R4 G4-04, G4-06 | Ventana aceptada para el prototipo: 24 h o 63 escrituras |
| HIGH | Adyacencia física no demostrable | Ronda 4 | Decisión: solo telemetría |
| HIGH | Sin segunda implementación, sin análisis formal del handshake de enlace | — | Todo lo dicho sobre interoperabilidad es hipótesis |
| MEDIUM | Ventana de 36 s de coste obsoleto | GD-09 | Compromiso entre ventana y carga |
| MEDIUM | Semilla de muestreo filtrada a un receptor malicioso | GE-04 | No deja rastro |
| MEDIUM | Declarar de más unas pocas tramas pasa casi siempre | GE-05 | Garantía estadística |
| MEDIUM | Un recibo no prueba almacenamiento; avería y mentira de un testigo son indistinguibles | GB-10, GB-11 | Límite del mecanismo |
| MEDIUM | Coste sin medir: firmas por escritura de estado, desafíos por ruta, un MAC por trama, ChaCha20-Poly1305 en hardware | — | Necesita prototipo |
| MEDIUM | Inundación de K-HELLO: cada uno cuesta una X25519 y una cadena de certificados | Sección 8.7 | Sin mecanismo de contención |
| MEDIUM | Un solo contador por dirección con varias fibras | Sección 8.7 | Decisión de formato pendiente |
| LOW | `Max_Path_Len` analizada y no aplicada; `Allowed_Neighbors` definida y no usada | GF-15 | Pendiente de decisión |
| LOW | Dos convenciones de nonce: big-endian por salto, little-endian extremo a extremo | Sección 8.2 | El E2E lo fija Noise |

### Qué no puede darse por resuelto

Siguiendo el criterio del ingeniero jefe: nada de lo que depende de TPM, flash, fuentes de entropía, relojes o pérdidas está resuelto, porque todo eso es simulado. Lo que sí queda cubierto por pruebas con criptografía real en la implementación de referencia es: el formato y la verificación de recibos, el análisis y la validación de certificados, el handshake v2, y el formato, la autenticación, el anti-replay y el cambio de fase de las tramas por salto.

### Especificado y sin código

- CONFIRM\_I y CONFIRM\_R (L06), y la comprobación de versión y tipo de K-HELLO en L04. El código deriva `k_conf` y comprueba solo los bytes reservados.
- Las claves `k_tok_r2i` y `k_ack_r2i`. El código deriva solo el sentido i2r.
- Los temporizadores: una hora y 2⁴⁸ tramas para el cambio de fase, 24 h para el handshake completo, `T_CHAL`, `T_RECHECK`, `T_BATCH`, y el intervalo de 60 s de resiembra.
- La triple copia de COMMIT, CLOSED, REVEAL y ACK. Las pérdidas se simulan con un indicador.
- El formato binario de los mensajes K-WQRY, COMMIT, CLOSED, REVEAL y ACK como cuerpo de tramas de control: están definidos sus campos, no su envoltorio.
- La regla “escribir antes de firmar” del testigo y la personalización del generador con `Switch_ID` y `Boot_Counter` en la clase de entropía de esta ronda.
- La integración de los recibos con el fichero de estado `KKS2` y con el ancla real: en las pruebas de recibos el estado es una etiqueta y el ancla vale 0.

Un segundo equipo puede implementar hoy, sin interpretar nada, KKUET\_CERT, K-HELLO v2 con su derivación de claves, la trama por salto, el checkpoint y el recibo. Para el resto de mensajes de control todavía tendría que decidir el envoltorio por su cuenta.
