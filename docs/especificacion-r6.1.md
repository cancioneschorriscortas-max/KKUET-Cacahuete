# KKUET — Especificación consolidada R6.1 (congelada para auditoría)

29 dic 2026

## 0. Estado, alcance y cambios de R6.1

Este documento reúne en un solo sitio los formatos y reglas vigentes de KKUET tras la ronda 6.1 y queda congelado para una auditoría externa. Sustituye a los documentos de las rondas 1 a 6 como referencia; aquellos se conservan como historial de por qué cada regla es como es.

KKUET es una propuesta experimental. No es un estándar, no tiene ninguna implementación independiente, y todo lo que depende de hardware (TPM, flash, fuentes de entropía, relojes, enlaces ópticos) está simulado. Las secciones 11 y 12 dicen qué está probado y qué no.

### Versiones vigentes

| Elemento | Versión | Sustituye a |
| --- | --- | --- |
| Certificado | `KKC1` con lista de vecinos canónica obligatoria | R5 |
| Lista de revocación | `KKR1` con estados FRESH, GRACE, EXPIRED | R6 |
| Handshake de enlace | v2 (K-HELLO versión 0x04) con filtro L00 | R3, R5, R6 |
| Trama por salto | Cabecera de 12 bytes, fases 0 a 254 | R5 |
| Anuncio de ruta | v4: bloque de 184 bytes con `Cert_Hash` | R1 (134), R2 (150), R3 (152) |
| Fichero de estado | `KKS3` con cota de hora e índice de listas | R3, R4 (`KKS2`) |
| Checkpoint y recibo | v2 y v1 | R4 |
| Transporte extremo a extremo | Noise IK; cabecera de 16 bytes | R1 (12), R2 |

### Qué cambió en R6.1

Cada punto de la revisión del arquitecto se reprodujo contra el código de R6 antes de corregirlo.

| Hallazgo de la revisión | Reproducido | Corrección | Prueba |
| --- | --- | --- | --- |
| La cota de hora por quórum se pierde al reiniciar | Sí: tras reiniciar vale 0 y el caducado se acepta | La cota se guarda en `KKS3` | P-01, P-02 |
| La versión de la lista no sobrevive de forma demostrable | — | `KKS3` guarda número y hash de cada lista; una lista en disco que no coincide se descarta con alarma | P-03, P-04 |
| HOLDOVER sin límite | — | A las 72 h sin quórum, modo EXPIRED y sesión restringida | P-08 |
| Lista fechada en el futuro aceptada sin sincronizar, con daño permanente | Sí: la cota subía 5 años para siempre | La fecha de las listas es una cota aparte que sigue a la lista vigente; la CA puede corregirla | P-06, P-07 |
| La sesión sobrevive a la caducidad de la lista | Sí: nada la cerraba | Revalidación cada 300 s y vida máxima de 24 h | S1-02 a S1-04 |
| Lista de vecinos no canónica | Sí: desordenada y repetida se aceptaban | Orden estricto, sin repetir, 24 como máximo | N1-01, N1-02 |
| Go: byte sobrante en la cadena de certificados | — | Rechazo L01 | G-06 |
| Go: sin validación de clave ni Ed25519 estricta | — | Verificación estricta propia; 18 de 18 vectores y 21 de 21 certificados con el mismo veredicto que Python | G-02, G-03 |
| Go: hora fija | — | Modelo de reloj portado | G-04, G-14 a G-16 |
| Go: rutas de un solo bloque | — | Rutas v4 de varios bloques con petición de certificados | G-05, G-08 a G-11 |
| Go: faltan claves de token y acuse | — | Las nueve claves derivadas y comparadas | G-01 |
| Go: anti-replay sin límite de memoria | — | Ventana circular de 2048 bits | G-12 |
| Go: ciclo de fases sin probar | — | 254 cambios con eco y rechazo del 255 | G-13 |

Cambios que no venían en la revisión y que añadí:

- **L00.** Un K-HELLO cuyo `Switch_ID` no está en la lista de vecinos propia se descarta antes de cualquier operación criptográfica. Reduce el coste de un desconocido a una comparación (N1-03, G-07). No frena a quien declara el identificador de un vecino (N1-04).
- **Sesión restringida.** Sin hora autenticada pasada la ventana de arranque, o con HOLDOVER agotado, la sesión solo admite mensajes de hora, listas y certificados. Así un nodo puede sincronizarse sin que el fallo cerrado lo deje bloqueado.
- **Sustitución de sesión.** Un handshake nuevo de un vecino con sesión activa corre en paralelo y solo la sustituye al verificar su CONFIRM (I1-01, I1-02).

R6.1 tiene 44 pruebas; todas dan lo previsto y 3 documentan riesgos abiertos. En la primera ejecución fallaron cuatro, todas por errores del guión de pruebas y ninguna por las implementaciones; están anotadas en el JSON.

## 1. Convenciones, primitivas y etiquetas

Todos los enteros van en big-endian salvo donde se indique. Todas las estructuras son de longitud fija o llevan su longitud explícita; una longitud que no cuadra exactamente es motivo de rechazo.

| Primitiva | Uso | Referencia |
| --- | --- | --- |
| Ed25519 | Firmas | RFC 8032, con la verificación estricta de abajo |
| X25519 | Acuerdo de claves | RFC 7748. Un resultado de 32 ceros aborta |
| SHA-256, HMAC-SHA256 | Hashes, derivación, MAC | FIPS 180-4, RFC 2104 |
| SHA-512 | Solo dentro de Ed25519 | — |
| SHA3-256 | Solo para `Switch_ID` y `Key_ID` | FIPS 202 |
| ChaCha20-Poly1305 | Cifrado autenticado | RFC 8439 |
| Noise IK | Solo en el transporte extremo a extremo | Noise Protocol Framework rev. 34 |
| HMAC\_DRBG | Generador aleatorio | NIST SP 800-90A |

`clave(PRK, etiqueta)` = HMAC-SHA256( PRK, etiqueta ASCII ‖ 0x01 ), 32 bytes.

### Verificación estricta de Ed25519

```
V1  clave de 32 bytes y firma de 64
V2  S (los 32 últimos bytes, little-endian) < L
V3  A = clave pública: y < p; en la curva; no (x = 0 con bit de signo 1); [8]A ≠ identidad; [L]A = identidad
V4  R = los 32 primeros bytes: mismas reglas de codificación; [8]R ≠ identidad
V5  k = SHA-512( R || A || mensaje ) mod L;  codificar( [S]B − [k]A ) = R, comparando bytes
```

La ecuación es sin cofactor. La verificación por lotes queda prohibida. La función de verificación de una biblioteca no basta: OpenSSL acepta 6 de los 17 vectores negativos y libsodium 1.

### Etiquetas de dominio

Salvo las dos marcadas, cada etiqueta se rellena con ceros hasta 16 bytes.

| Etiqueta | Dónde |
| --- | --- |
| `KKUET-CERT-v1`, `KKUET-CERTH-v1` | Firma y hash de certificado |
| `KKUET-SRL-v1` | Firma de lista de revocación |
| `KKUET-TIME-v1` | Declaración de hora |
| `KKUET-LINK-TH-v2` (16 bytes exactos) | Hash del handshake de enlace |
| `KKUET-LINK-AU-I`, `KKUET-LINK-AU-R` | Firmas AUTH |
| `KKUET-LSID-v3` | Identificador de sesión de enlace |
| `KKUET-ROUTE-v4`, `KKUET-RBH-v4` | Firma de bloque de ruta y hash de encadenado |
| `KKUET-REVCHAL-v2` (16 bytes exactos), `KKUET-REVBAT-v1` | Desafío de frescura y declaración por lotes |
| `KKUET-CKPT-v2`, `KKUET-CKID-v1`, `KKUET-WSET-v1` | Checkpoint, su identificador y el conjunto de testigos |
| `KKUET-WRCPT-v1`, `KKUET-WRSP-v1` | Recibo y respuesta de testigo |
| `KKUET-STCH-v1` | Cadena de hashes del estado |
| `KKUET-SMPC-v1`, `KKUET-SACK-v2` | Compromiso de semilla y acuse de muestreo |
| `KKUET-LEDGER-v1` | Libro de contabilidad |
| `KKUET-DRBG-v1`, `KKUET-SEEDFP-v1` | Personalización del generador y huella de semilla |

Etiquetas de clave, en ASCII y seguidas de 0x01: `KKUET-LINK enc i2r`, `enc r2i`, `tok i2r`, `tok r2i`, `ack i2r`, `ack r2i`, `confirm`, y `KKUET-LINK rekey`. Prólogo de Noise: `KKUET-E2E-v1`.

## 2. Identidad: KKUET\_CERT y KKUET\_SRL

La identidad de un switch es `Switch_ID` = SHA3-256 de su clave pública Ed25519. Un certificado liga esa identidad a su clave X25519, a su periodo de validez y a la lista de vecinos con los que puede enlazarse. Ninguno de los dos formatos es X.509.

### 2.1 KKUET\_CERT

| Desplazamiento | Longitud | Campo | Regla |
| --- | --- | --- | --- |
| 0 | 4 | Magia | ASCII `KKC1` |
| 4 | 1 | Versión | 1 |
| 5 | 1 | Tipo | 1 raíz, 2 intermedia, 3 switch |
| 6 | 2 | Flags | 0 |
| 8 | 8 | Número de serie | Único por emisor |
| 16 | 32 | `Issuer_Key_ID` | SHA3-256 de la PK\_ID del emisor |
| 48 | 32 | `Subject_ID` | SHA3-256( PK\_ID ) |
| 80 | 32 | PK\_ID | Ed25519 |
| 112 | 32 | PK\_DH | X25519; ceros en una CA |
| 144 | 8 | `Not_Before` | Segundos UTC |
| 152 | 8 | `Not_After` | Segundos UTC |
| 160 | 2 | `Ext_Len` | E, de 0 a 1024 |
| 162 | E | Extensiones | Tipo (1) ‖ Flags (1, bit 0 = crítica) ‖ Longitud (2) ‖ Valor; tipos en orden estrictamente creciente |
| 162 + E | 64 | Firma | Ed25519 del emisor sobre `KKUET-CERT-v1` ‖ bytes 0 a 161 + E |

`Cert_Hash` = SHA-256( `KKUET-CERTH-v1` ‖ certificado completo ).

| Extensión | Valor | Regla |
| --- | --- | --- |
| 0x01 `Allowed_Neighbors` | `Switch_ID` de 32 bytes | Obligatoria en tipo 3. Orden estrictamente creciente byte a byte, sin repetir, 24 como máximo |
| 0x02 `Max_Path_Len` | 1 byte | Solo en CA. Se analiza; no se aplica |
| 0x04 `Device_Info` | UTF-8 libre | — |
| Otra | — | Se ignora si no es crítica; rechazo si lo es |

Validación. El primer fallo rechaza. C01 a C15 en este orden; después, por cada certificado desde el switch hacia la raíz, C16, C17, C20, C21, C19, C24, C23 y C22; en la raíz, C18 y C19.

| Código | Comprobación |
| --- | --- |
| C01 | Longitud ≥ 226, `Ext_Len` ≤ 1024, longitud total = 226 + `Ext_Len` |
| C02 a C05 | Magia; versión; tipo en {1, 2, 3}; flags a cero |
| C06 a C09 | Extensión truncada; orden o repetición; flags de extensión > 1; crítica desconocida |
| C10 | `Subject_ID` = SHA3-256( PK\_ID ) |
| C11 | PK\_ID pasa la regla V3 |
| C12 | Tipo 3 con PK\_DH distinta de cero; tipos 1 y 2 con PK\_DH a cero |
| C13 | `Not_Before` ≤ `Not_After` |
| C14 | Extensiones conocidas bien formadas, canónicas y en un tipo permitido |
| C15 | Tipo esperado para el uso (3 en handshake y en rutas) |
| C16, C17 | Vigencia según la sección 3 |
| C18 | Raíz autoemitida y presente en el almacén local de confianza |
| C19 | Firma estricta correcta bajo la PK\_ID del emisor |
| C20, C21 | Emisor presente en la cadena; emisor de tipo 1 o 2 |
| C22 | Como mucho dos emisores hasta la raíz incluida |
| C23 | Número de serie no revocado en la lista de su emisor |
| C24 | Existe lista del emisor y no está en estado EXPIRED |

### 2.2 KKUET\_SRL

| Desplazamiento | Longitud | Campo |
| --- | --- | --- |
| 0 | 4 | ASCII `KKR1` |
| 4 | 1 | Versión = 1 |
| 5 | 3 | Ceros |
| 8 | 32 | `Issuer_Key_ID` |
| 40 | 8 | `SRL_Number`, creciente por emisor |
| 48 | 8 | `Issued_At` |
| 56 | 8 | `Next_Update` |
| 64 | 4 | `Count` = N, de 0 a 65536 |
| 68 | 8N | Series en orden estrictamente creciente |
| 68 + 8N | 64 | Ed25519 de la CA sobre `KKUET-SRL-v1` ‖ bytes 0 a 67 + 8N |

| Código | Rechazo al aceptar una lista |
| --- | --- |
| S01 | Formato o longitud |
| S02 | Series no crecientes o repetidas |
| S04 | Emisor desconocido |
| S03 | Firma |
| S07 | Nodo con hora autenticada e `Issued_At` > Hora() + 300 |
| S05 | `SRL_Number` menor que el guardado |
| S06 | Mismo número y contenido distinto: equivocación de la CA |

Al aceptarla: se guarda la lista; se registran su número y su SHA-256 en el fichero de estado; es un cambio crítico (ancla TPM); se recalcula la cota de listas de la sección 3; se revalidan todas las sesiones.

| Estado de la lista de un emisor | Condición | Consecuencia |
| --- | --- | --- |
| FRESH | Hora() ≤ `Next_Update` | Aceptar |
| GRACE | Hasta `Next_Update` + 24 h | Aceptar, registrar aviso y pedir lista nueva. **Un certificado revocado en una lista que aún no ha llegado se sigue aceptando** |
| EXPIRED | Después | C24: ningún handshake nuevo; las sesiones activas se cierran en la siguiente revalidación |

Las 24 h de gracia son un valor de laboratorio, no una regla de seguridad.

## 3. Reloj

Un nodo no confía en su reloj local para decidir vigencias. Mantiene dos cotas inferiores de la hora y una estimación acordada con sus testigos.

```
Floor      cota permanente. Solo la sube la hora por quórum. Se guarda en el fichero de estado. Nunca baja.
SRL_Time   mayor Issued_At entre las listas de revocación VIGENTES. Sigue a las listas: si la CA publica
           una lista posterior con fecha menor, baja.
Est        hora del último quórum + tiempo monotónico transcurrido
Modo       UNSYNCED | SYNCED | HOLDOVER (más de 24 h desde el quórum) | EXPIRED (más de 72 h)

Hora() = max( RTC, Floor, SRL_Time ) en UNSYNCED;  max( Est, Floor, SRL_Time ) en los demás modos

Declaración de hora (168 bytes), respuesta de un testigo a TIME_REQ( Nonce de 16 bytes ):
    "KKUET-TIME-v1" || Witness_ID (32) || Requester_ID (32) || Nonce (16) || UTC (8) || Ed25519 del testigo

Quórum, con f bizantinos tolerados: declaraciones válidas de 2f + 1 testigos distintos; se ordenan y se toma
    la (f + 1)-ésima menor, v.   Est = max( v, Floor );  Modo = SYNCED;  Floor = max( Floor, v − 300 )
    Floor se escribe en el estado cuando supera en 3600 s al valor guardado.

Vigencia de un certificado:
    max( Floor, SRL_Time ) > Not_After                 → C17
    con hora autenticada:  Hora() − 300 > Not_After    → C17;   Hora() + 300 < Not_Before → C16
    en UNSYNCED:           Hora() > Not_After          → C17;   Hora() < Not_Before       → C16

Sesión restringida: Modo = EXPIRED, o Modo = UNSYNCED con más de 600 s desde el arranque.
    Solo se admiten mensajes de hora, listas y certificados. Tramas de datos y anuncios de ruta se descartan (M03).
```

`Not_Before` nunca sube ninguna cota: una CA puede emitir certificados posfechados.

| Situación | Qué se garantiza |
| --- | --- |
| Reloj atrasado, 2f + 1 testigos alcanzables, como mucho f mentirosos | Lo caducado se rechaza tras el quórum; un testigo no puede atrasar ni adelantar la hora |
| Reloj atrasado y reinicio | La cota guardada se restaura; se pierde como mucho 1 h de avance no escrito |
| Reloj atrasado, sin testigos, llega una lista reciente | Se rechaza lo caducado antes de su fecha |
| Nodo aislado sin ninguna fuente | **Nada.** Acepta lo caducado desde su cota y, pasados 600 s, queda en sesión restringida |
| Lista con fecha futura en un nodo sin hora | Rechazos mientras esté vigente; lo corrige la siguiente lista de la CA |
| Más de f testigos mentirosos | **Nada.** La hora queda envenenada |

Un prototipo de dos nodos no puede reunir tres testigos. Debe configurarse con f = 0, donde basta una declaración y no hay tolerancia a un testigo mentiroso.

## 4. Enlace: handshake v2, sesión y trama por salto

Dos switches vecinos establecen una sesión con un intercambio de ocho registros y después solo intercambian tramas cifradas. Este handshake es una propuesta de este trabajo, no el de KKUET 3.3.3, y no tiene análisis formal.

### 4.1 Registros previos a las claves

Registro: Tipo (1) ‖ Longitud (2) ‖ Cuerpo. Orden: HELLO\_I, HELLO\_R, CERT\_CHAIN del iniciador, CERT\_CHAIN del respondedor, AUTH del iniciador, AUTH del respondedor, CONFIRM del iniciador, CONFIRM del respondedor. **Cada extremo verifica el registro recibido antes de enviar el suyo siguiente.**

| Tipo | Registro | Cuerpo |
| --- | --- | --- |
| 0x01, 0x02 | HELLO\_I, HELLO\_R | K-HELLO, 128 bytes |
| 0x03 | CERT\_CHAIN | N (1) ‖ N veces \[longitud (2) ‖ certificado\]; el propio primero. Sin bytes sobrantes |
| 0x04 | AUTH | 64 bytes |
| 0x05 | CONFIRM | 32 bytes |

K-HELLO:

| Desplazamiento | Longitud | Campo |
| --- | --- | --- |
| 0 | 1 | 0x01 iniciador, 0x02 respondedor |
| 1 | 1 | Versión = 0x04 |
| 2 | 2 | `Port_ID` |
| 4 | 32 | `Switch_ID` |
| 36 | 8 | `Boot_Counter` |
| 44 | 16 | `Session_Nonce`, del generador aleatorio |
| 60 | 32 | Efímera X25519 pública, del generador aleatorio |
| 92 | 32 | `Cert_Hash` del certificado propio |
| 124 | 4 | Reservado para atestación física: ceros |

El iniciador es el extremo con `Switch_ID` menor, comparado byte a byte.

```
TH        = SHA-256( "KKUET-LINK-TH-v2" || HELLO_I || HELLO_R )
AUTH_x    = Ed25519.Sign( SK_ID de x, "KKUET-LINK-AU-I" o "-R" (rellenada a 16) || TH )
dh        = X25519( efímera privada propia, efímera pública del otro )
PRK       = HMAC-SHA256( clave = TH, mensaje = dh )
k_enc_i2r, k_enc_r2i, k_tok_i2r, k_tok_r2i, k_ack_i2r, k_ack_r2i, k_conf = clave( PRK, etiqueta )
CONFIRM_I = HMAC-SHA256( k_conf, "I" || TH );   CONFIRM_R = HMAC-SHA256( k_conf, "R" || TH )
Link_Session_ID = SHA-256( "KKUET-LSID-v3" || TH )[0..15]
```

| Código | Comprobación, en este orden |
| --- | --- |
| L04 | Registro bien formado; versión 0x04; reservado a cero; el rol corresponde al orden de los `Switch_ID` |
| L00 | El `Switch_ID` del K-HELLO está en mi `Allowed_Neighbors`. Si no, descartar sin más trabajo |
| L01 | CERT\_CHAIN bien formado y su primer certificado pasa la sección 2 |
| L02 | `Cert_Hash` del K-HELLO = hash del certificado presentado |
| L03 | `Switch_ID` del K-HELLO = `Subject_ID` del certificado |
| L07 | Cada certificado nombra al otro en su `Allowed_Neighbors` |
| L08 | `dh` distinto de 32 ceros |
| L05 | AUTH verifica de forma estricta bajo la PK\_ID del certificado y la etiqueta del rol contrario |
| L06 | CONFIRM coincide, en tiempo constante |

### 4.2 Vida de la sesión

- Las claves viven solo en memoria. Tras un reinicio hay que hacer un handshake nuevo.
- Cada 300 s se revalida el certificado del otro extremo. Si falla, la sesión se cierra.
- Vida máxima: 24 h. Después, handshake completo.
- Un K-HELLO de un vecino con sesión activa abre un handshake en paralelo. La sesión antigua solo se sustituye cuando el CONFIRM nuevo verifica.

### 4.3 Trama

| Desplazamiento | Longitud | Campo |
| --- | --- | --- |
| 0 | 1 | `Frame_Type`: 0x10 datos, 0x11 control, 0x12 cambio de fase |
| 1 | 1 | `Key_Phase`, 0 a 254 |
| 2 | 2 | `Payload_Len` = P |
| 4 | 8 | `Packet_Counter` |
| 12 | P | Texto cifrado |
| 12 + P | 16 | Tag |

```
ChaCha20-Poly1305;  clave = K[dirección][fase];  nonce = 00 00 00 00 || los 8 bytes del contador tal como viajan;
AAD = los 12 bytes de cabecera.
K[d][0] = k_enc_d;   K[d][p+1] = HMAC-SHA256( K[d][p], "KKUET-LINK rekey" || 0x01 )
Emisor:   contador desde 0 en cada fase; cambia de fase antes de 2^48 tramas o de 3600 s; no pasa de la fase 254.
Receptor: acepta la fase actual c; acepta c+1 y avanza solo si el tag verifica; acepta c−1 durante 2 s.
```

| Orden | Comprobación | Error |
| --- | --- | --- |
| 1 | Longitud ≥ 28 | E\_LEN |
| 2 | Tipo conocido | E\_TYPE |
| 3 | `Payload_Len` = longitud − 28 | E\_LEN |
| 4 | Fase admisible | E\_PHASE |
| 5 | Contador < 2⁴⁸ | E\_COUNTER\_LIMIT |
| 6 | Ventana anti-replay | E\_REPLAY\_OLD, E\_REPLAY\_DUP |
| 7 | Tag | E\_TAG |
| 8 | Actualizar ventana y fase | — |

Ventana anti-replay, por fase: mapa circular de 2048 bits indexado por contador módulo 2048 y un máximo. Antiguo si máximo − contador ≥ 2048. Al avanzar el máximo se limpian los bits intermedios, o todos si el salto es ≥ 2048. Solo se actualiza tras verificar el tag. Las tramas rechazadas se descartan en silencio y se cuentan.

## 5. Mensajes de control

El texto en claro de una trama 0x11 es: Tipo de mensaje (1) ‖ Cuerpo. Un mensaje por trama. Un tipo desconocido se descarta y se cuenta (M01); una longitud incorrecta, M02; un mensaje no permitido en sesión restringida, M03.

| Tipo | Mensaje | Cuerpo | Implementado |
| --- | --- | --- | --- |
| 0x20 | TIME\_REQ | Nonce (16) | Python y Go |
| 0x21 | TIME\_RESP | Declaración de hora (168) | Python y Go |
| 0x30 | SRL\_ADVERT | `Issuer_Key_ID` (32) ‖ `SRL_Number` (8) | Python y Go |
| 0x31 | SRL\_REQ | `Issuer_Key_ID` (32) | Python y Go |
| 0x32 | SRL\_DATA | Lista completa | Python y Go |
| 0x40 | ROUTE\_UPDATE | Anuncio v4 | Python y Go |
| 0x41 | ROUTE\_RESULT | Código (1) ‖ métrica (2). Solo diagnóstico de pruebas | Python y Go |
| 0x50 | CKPT | Checkpoint (124) ‖ firma (64) ‖ n (1) ‖ f (1) ‖ n veces `Witness_ID` | Python |
| 0x51 | RECEIPT | Recibo (237) | Python |
| 0x52 | WQRY | `Switch_ID` (32) ‖ Nonce (16) | Ninguno como mensaje |
| 0x53 | WRSP | Respuesta de testigo (185) ‖ checkpoint (124) ‖ firma (64) ‖ M (1) ‖ M recibos (237) | Ninguno como mensaje |
| 0x54 | CKPT\_COMMIT | `Checkpoint_ID` (16) ‖ M (1) ‖ M recibos (237) | Ninguno como mensaje |
| 0x60 | CERT\_REQ | `Subject_ID` (32) ‖ `Cert_Hash` (32) | Go pide, Python responde |
| 0x61 | CERT\_BUNDLE | N (1) ‖ N veces \[longitud (2) ‖ certificado\] ‖ K (1) ‖ K veces \[`Issuer_Key_ID` (32) ‖ `SRL_Number` (8)\]. N = 0 si no se tiene | Go y Python |
| 0x62 | CERT\_STATUS | `Cert_Hash` (32) ‖ código (1) | Go emite |
| 0x70 | REVCHAL | Desafío de frescura (170) | Ninguno como mensaje |
| 0x71 | REVBAT | Declaración (255) ‖ P (1) ‖ P veces \[lado (1) ‖ hash (32)\] | Ninguno como mensaje |
| 0x80 a 0x84 | SAMPLE\_COMMIT, CLOSED, REVEAL, ACK, VOID | Ventana (4) seguida de: compromiso (32); mapa (128); semilla (32); tag (16); nada | Ninguno como mensaje |
| 0x90 | LINK\_REPORT | Informe de enlace (40) | Ninguno |
| 0x91 | LEDGER | Libro (196) | Ninguno como mensaje |

“Ninguno como mensaje” significa que la estructura del cuerpo está implementada y probada en Python, pero nunca ha viajado dentro de una trama. Los números de tipo de esas filas se asignan aquí por primera vez.

## 6. Encaminamiento

Un destino se anuncia con una cadena de bloques firmados, uno por salto. Cada bloque nombra a su único destinatario, se encadena al anterior por hash y fija qué certificado del firmante vale. El protocolo deriva de Babel (RFC 8966) en la condición de factibilidad y los números de secuencia, pero no es Babel ni interopera con él.

### 6.1 Anuncio de ruta v4

Cabecera, 44 bytes: `Target_Switch_ID` (32) ‖ `Target_Epoch_ID` (8) ‖ `Route_SeqNo` (2, de 1 a 65535) ‖ `Block_Count` (1, de 1 a 32) ‖ `Flags` (1, cero).

Bloque, 184 bytes; el bloque 0 es el del origen:

| Desplazamiento | Longitud | Campo |
| --- | --- | --- |
| 0 | 32 | `Signer_Switch_ID` |
| 32 | 32 | `Next_Switch_ID`: único nodo que puede extender o consumir el bloque |
| 64 | 16 | `Link_Session_ID` del enlace Signer–Next |
| 80 | 2 | `Block_Rev` |
| 82 | 2 | `Out_Cost`: coste Signer → firmante anterior, según Signer. 0 en el bloque 0 |
| 84 | 2 | `In_Cost`: coste Next → Signer, según Signer |
| 86 | 2 | `Cumulative_Metric`. 0 en el bloque 0 |
| 88 | 32 | `Cert_Hash` del certificado del firmante |
| 120 | 64 | Firma |

```
SigInput_i (211) = "KKUET-ROUTE-v4" || bytes 0..41 de la cabecera || i (1) || Prev_Block_Hash_i (32) || bloque_i[0..119]
Prev_Block_Hash_0 = 32 ceros;   Prev_Block_Hash_i = SHA-256( "KKUET-RBH-v4" || SigInput_{i-1} || Firma_{i-1} )
sat(a, b) = 0xFFFF si a o b valen 0xFFFF o a + b ≥ 0xFFFF; si no, a + b
Cumulative_i = sat( Cumulative_{i-1}, max( In_Cost_{i-1}, Out_Cost_i ) )
Métrica en el receptor R = sat( Cumulative último, max( In_Cost último, coste local de R hacia su vecino ) )
Target_Epoch_ID = Boot_Counter (32 bits altos) || Wrap_Counter (32 bits bajos, en memoria)
Retracción: Out_Cost = 0xFFFF en el bloque del nodo que pierde su siguiente salto.
```

### 6.2 Reglas del receptor R que recibe de su vecino P

| Regla | Comprobación | Estado |
| --- | --- | --- |
| R1 | Longitud exacta; `Flags` = 0; `Block_Count` entre 1 y 32 | Python y Go |
| R2 | `Route_SeqNo` ≠ 0 | Python y Go |
| R3 | Bloque 0: firmante = destino, `Out_Cost` = 0, acumulado = 0 | Python y Go |
| R4 | `Signer_i` = `Next_{i-1}` | Python y Go |
| R5 | Ningún firmante repetido ni igual a R | Python y Go |
| R6 | `In_Cost` ≥ 1; `Out_Cost` ≥ 1 para i ≥ 1 | Python y Go |
| R7 | Acumulado coherente con la fórmula | Python y Go |
| R8 | El certificado indicado por `Cert_Hash` está en la caché, su `Subject_ID` es el firmante y pasa la sección 2 completa, ahora | Python y Go |
| R9 | Firma estricta correcta | Python y Go |
| R10, R11, R12 | `Next` final = R; firmante final = P; `Link_Session_ID` final = sesión viva con P | Python y Go |
| R22 | Cada par de firmantes consecutivos, y el último con R, se nombran mutuamente en sus listas de vecinos | Python y Go |
| R13, R14, R15 | Época no menor que la conocida; secuencia no menor; una secuencia caduca 180 s después de verse por primera vez | Python, sobre el formato v3 |
| R16, R17, R18 | Por arista (firmante, siguiente): revisión no menor que la vista; misma revisión y otro contenido es equivocación; máximo 256 aristas por destino | Python, sobre el formato v3 |
| R19, R20, R21 | Desafío de frescura: revisión no vigente; sin respuesta en 5 s; respuesta inválida | Python, sobre el formato v3 |

Si falta algún certificado, la ruta queda pendiente y sin métrica: R pide cada uno con CERT\_REQ por `Cert_Hash`. Si el vecino no lo entrega, la ruta se rechaza. Nunca se acepta a medias. La caché guarda certificados, no veredictos: vigencia y revocación se reevalúan en cada uso.

### 6.3 Frescura

- El origen incrementa `Route_SeqNo` cada 60 s y como mucho una vez cada 15 s a petición. Tras 65535 pasa a (época + 1, secuencia 1). Tras un reinicio, época nueva.
- `Block_Rev` empieza en 0 con cada secuencia y sube cada vez que el firmante firma un contenido distinto para la misma arista.
- Desafío por salto, cada 30 s mientras la ruta se use: R envía a cada firmante salvo el último un desafío de 170 bytes, `KKUET-REVCHAL-v2` ‖ destino ‖ época ‖ secuencia ‖ firmante ‖ siguiente ‖ R ‖ nonce (16).
- El firmante agrupa los desafíos de 1 s y responde con una declaración de 255 bytes: `KKUET-REVBAT-v1` ‖ bytes 16 a 121 del desafío ‖ estado (1) ‖ revisión vigente (2) ‖ SHA-256 del SigInput vigente (32) ‖ raíz de Merkle (32) ‖ número de hojas (2) ‖ firma. Hoja = SHA-256( 0x00 ‖ desafío ); nodo = SHA-256( 0x01 ‖ izquierda ‖ derecha ); un nodo sin pareja sube sin cambios.
- Obsolescencia máxima: 36 s. No es frescura instantánea.

### 6.4 Coste de un enlace

```
coste(X→Y) = 0xFFFF si N(X→Y) = 0 o N(Y→X) = 0
           = min( 65534, floor( 800 / N(X→Y) ) + floor( RTT_us / 1000 ) + penalización )
N(X→Y)  = fibras en TX_Enabled de X, RX_Locked de Y y no en RX_Degraded de Y
RTT_us  = mínimo de las 8 últimas medidas de ida y vuelta tomadas por el propio nodo; no usa nada declarado por el vecino
Penalización = max( la que declara el receptor, la que el emisor mide por muestreo ): 200 con pérdida ≥ 1 %, 50 con ≥ 0,1 %
Coste efectivo = max( vista del emisor, vista del receptor ): es lo que calcula el verificador con In_Cost y Out_Cost
Empeorar se aplica de inmediato; mejorar, tras 30 s estables.
```

Informe de enlace, 40 bytes, cada segundo: `Report_Seq` (4) ‖ `Echo_Peer_Seq` (4) ‖ `TX_Enabled` (8) ‖ `RX_Locked` (8) ‖ `RX_Degraded` (8) ‖ `RX_Penalty` (2) ‖ reservado (2) ‖ `RTT_us` (4). Sin informe en 3 s, los mapas del vecino valen cero.

Las marcas de tiempo son telemetría y alarma frente a una línea base de puesta en servicio. No prueban distancia.

## 7. Transporte extremo a extremo

Entre dos switches no vecinos, el tráfico va cifrado con claves de un handshake Noise IK. Es el único sitio donde se usa Noise.

```
Protocolo:  Noise_IK_25519_ChaChaPoly_SHA256, sin modificadores.  Prólogo: ASCII "KKUET-E2E-v1".
Estáticas:  las PK_DH de los certificados.
Patrón:     premensaje <- s;  mensaje 1: -> e, es, s, ss;  mensaje 2: <- e, ee, se
Claves:     (k_i2r, k_r2i) = Split() de Noise. El handshake hash h no se usa nunca como material de clave.

Datagrama:  Receiver_Session_ID (8) || Counter (8, big-endian) || texto cifrado || tag (16)
            nonce = 00 00 00 00 || Counter en little-endian (lo fija Noise);  AAD = los 16 bytes de cabecera
Receiver_Session_ID = BE16( Boot_Counter mod 65536 ) || 6 bytes aleatorios, distinto de cualquiera activo o en cuarentena (120 s);
            tras 8 intentos fallidos, error: no se entrega un duplicado.
Anti-replay: ventana de 2048, igual que en el enlace.  Counter = 2^64 − 1 prohibido.
El respondedor no da la sesión por confirmada hasta recibir un datagrama válido: el mensaje 1 es repetible.
```

Autenticar la cabecera con AAD es una extensión de KKUET: el transporte de Noise usa AAD vacío. El handshake sí es conforme.

Sin definir: el contenido de los payloads de los dos mensajes, que deben transportar el certificado de cada extremo y su identificador de sesión. Hasta que lo esté, la vinculación entre la clave estática de Noise y el `Switch_ID` no está especificada. Tampoco está probado este transporte en Go.

## 8. Estado persistente, anclas y testigos

Un nodo guarda en flash un fichero de estado protegido por tres cosas: un MAC con clave sellada en el TPM, un contador ancla en el TPM, y recibos firmados por sus vecinos. Ninguna de las tres basta sola.

### 8.1 Fichero de estado KKS3

```
"KKS3" || Boot_Counter (4) || Write_Index (4) || Anchor_ID (4) || Prev_Chain_Hash (32)
       || Time_Floor (8) || Own_Epoch (8)
       || NT (4) || NT × [ Target_Switch_ID (32) || época máxima vista (8) ]
       || NS (4) || NS × [ Issuer_Key_ID (32) || SRL_Number (8) || SHA-256 de la lista (32) ]
       || HMAC-SHA256 (32), con clave sellada por el TPM

State_Chain_Hash = SHA-256( "KKUET-STCH-v1" || Prev_Chain_Hash || SHA-256( fichero sin el HMAC ) )
```

La escritura es atómica: fichero temporal, confirmación y renombrado. Las listas de revocación completas se guardan aparte; al arrancar, una lista cuyo número o hash no coincide con el estado se descarta con alarma.

| Contador del TPM | Cuándo se escribe |
| --- | --- |
| `Boot_Counter` | Una vez por arranque, antes de anunciar nada |
| `Anchor_ID` | Cambio crítico (lista de revocación, conjunto de testigos, evidencia de equivocación, ancla de confianza); 64 escrituras del fichero; o 24 h con algún cambio. Nunca más de una vez cada 10 min: si toca antes, queda pendiente |

Carga, antes de incrementar `Boot_Counter`: sin fichero o MAC incorrecto → FRÍO; `Boot_Counter` distinto del TPM → FRÍO; `Anchor_ID` distinto del TPM → ROLLBACK DETECTADO; después, consulta a los testigos.

### 8.2 Testigos

Cada switch tiene n = 4 testigos entre sus vecinos y tolera f = 1 bizantino. Quórum q = 3, que cumple 2q − n ≥ f + 1.

```
Checkpoint (124), firmado por el switch:
    "KKUET-CKPT-v2" || Switch_ID (32) || Boot_Counter (4) || Write_Index (4) || Anchor_ID (4) || State_Chain_Hash (32) || Witness_Set_Hash (32)
Witness_Set_Hash = SHA-256( "KKUET-WSET-v1" || n (1) || f (1) || Witness_ID ordenados )
Checkpoint_ID    = SHA-256( "KKUET-CKID-v1" || checkpoint )[0..15]

Recibo (237), firmado por el testigo:
    "KKUET-WRCPT-v1" || Switch_ID (32) || Witness_ID (32) || Boot, Write_Index, Anchor_ID (12) || State_Chain_Hash (32)
    || Witness_Set_Hash (32) || Checkpoint_ID (16) || Status (1) || Ed25519 del testigo sobre los 173 bytes anteriores
    Status: 1 guardado; 2 tengo uno posterior (los campos son los del mío); 3 mismo índice y otro contenido; 4 no estoy en ese conjunto

Respuesta a una consulta (185), firmada por el testigo:
    "KKUET-WRSP-v1" || Switch_ID (32) || Witness_ID (32) || Nonce (16) || Has (1) || Checkpoint_ID (16) || Boot (4) || Write_Index (4) || firma
```

- El testigo escribe en su flash antes de firmar un recibo con estado 1. Nunca responde en positivo sobre algo que no guardó.
- Una escritura está confirmada con recibos válidos de q testigos distintos. El switch reenvía esos recibos a todos los testigos, que los guardan junto al checkpoint.
- Veredicto de carga: algún testigo guarda un (arranque, índice) mayor → ROLLBACK DETECTADO; al menos q respuestas válidas y ninguna mayor → CONFIRMADO; menos → PROVISIONAL, que no bloquea el arranque. Un testigo que responde menos de lo que dice un recibo suyo queda señalado como inconsistente.
- FRÍO o ROLLBACK DETECTADO: alarma; durante 120 s no se instalan rutas; después se instala por destino la época más alta vista de cualquier vecino.

Un recibo prueba que el testigo firmó, no que siga guardando el dato. Pérdida de almacenamiento y mentira de un testigo son indistinguibles.

## 9. Entropía; muestreo y contabilidad

### 9.1 Generador aleatorio

```
Generador: HMAC_DRBG con SHA-256 (SP 800-90A).
Fuentes:   dos, físicamente independientes. Cada una con h_X = entropía mínima estimada en bits por byte (SP 800-90B).
Lectura:   N_X = max( 1024, techo( 512 / h_X ) ) bytes; N_X ≤ 4096, luego h_X ≥ 0,125.
Salud por lectura: completa; repetición con corte 1 + techo( 20 / h_X ); proporción adaptativa con ventana 512;
           más de 1/16 de bytes iguales entre las dos fuentes es fallo.
Instanciar: entrada = SHA-256(A) || SHA-256(B); nonce = SHA-256( "nonce" || A || B )[0..15];
           personalización = "KKUET-DRBG-v1" || Switch_ID || BE32(Boot_Counter), que no cuenta como entropía.
           Huella = SHA-256( "KKUET-SEEDFP-v1" || A || B )[0..15]; repetir una de las 16 últimas impide arrancar.
Resembrar: cada 1024 llamadas y como mucho cada 60 s.
Estados:   OK;  DEGRADED si en una resiembra falla una fuente, durante 3600 s como máximo;  FAIL en cualquier otro fallo.
           En FAIL no hay handshakes, nonces ni identificadores nuevos; las sesiones activas siguen hasta su límite.
Efímeras:  salida directa de generate(32). Una efímera repetida en el mismo arranque lleva a FAIL.
```

Nunca se instancia con una sola fuente. Las pruebas de salud no estiman entropía ni demuestran independencia.

### 9.2 Muestreo del tráfico con revelación diferida

Mide la pérdida de un enlace en un sentido sin que el receptor sepa qué tramas se auditan.

```
Token de una trama = HMAC-SHA256( k_tok de ese sentido, BE64(Packet_Counter) || trama completa )[0..15]
Ventana w = 1024 tramas consecutivas.  El receptor guarda el token de toda trama íntegra (anillo de 65536).

0. Emisor: Seed (32) del generador.            1. COMMIT( w, SHA-256( "KKUET-SMPC-v1" || Link_Session_ID || BE32(w) || Seed ) ), antes de la ventana
2. Tráfico normal.                             3. Receptor: CLOSED( w, mapa de 1024 bits: recibida íntegra o no )
4. Emisor, solo tras CLOSED: REVEAL( w, Seed ); el receptor comprueba el compromiso
5. Receptor: ACK( w, Tag ),  Tag = HMAC-SHA256( k_ack, "KKUET-SACK-v2" || Link_Session_ID || BE32(w) || Seed || mapa de CLOSED
                                   || token de cada trama declarada recibida Y muestreada, en orden )[0..15]
Muestreada ⇔ primer byte de HMAC-SHA256( Seed, BE64(Packet_Counter) ) < 16
Emisor: recalcula el Tag con el mapa de CLOSED.  Coincide → pérdida = ceros del mapa / 1024.  No → ventana perdida y alarma.
Cada mensaje se envía tres veces.  Sin COMMIT o ventana incompleta → VOID.  Sin CLOSED o sin ACK → ventana perdida.
REVEAL antes de CLOSED → el receptor honesto responde VOID.  Más de 2 VOID en 64 ventanas cuentan como perdidas.
```

Declarar de más m tramas pasa con probabilidad (15/16)ᵐ. Una semilla filtrada a un receptor malicioso no deja rastro.

### 9.3 Contabilidad

Libro, 196 bytes, cada 10 s por enlace: `KKUET-LEDGER-v1` ‖ informante (32) ‖ vecino (32) ‖ `Link_Session_ID` (16) ‖ intervalo (4) ‖ tramas y bytes enviados (8 + 8) ‖ tramas íntegras y bytes recibidos (8 + 8) ‖ firma.

Un descuadre entre dos libros señala un enlace, no un culpable. Pérdida física, congestión y descarte interno son declaraciones del propio nodo. Un nodo solo encarece su propio enlace, y solo con su propia medida por muestreo; lo demás genera alarma, no coste.

## 10. Parámetros

Todos los valores son provisionales de laboratorio. Ninguno está calibrado con hardware ni con tráfico real.

| Parámetro | Valor | Qué gobierna |
| --- | --- | --- |
| Margen de reloj | 300 s | Tolerancia al comparar vigencias con hora autenticada |
| Validez de la sincronización | 24 h | Paso de SYNCED a HOLDOVER |
| HOLDOVER máximo | 72 h | Paso a EXPIRED y sesión restringida |
| Ventana de arranque | 600 s | Tiempo sin hora autenticada antes de restringir la sesión |
| Paso de escritura de la cota | 3600 s | Avance de la cota que obliga a escribir el estado |
| Gracia de la lista de revocación | 24 h | Duración de GRACE |
| Revalidación de sesión | 300 s | Periodo de comprobación del certificado del vecino |
| Vida máxima de sesión | 24 h | Handshake completo obligatorio |
| Cambio de fase | 3600 s o 2⁴⁸ tramas | Renovación de clave por salto |
| Solape de fases | 2 s | Aceptación de la fase anterior |
| Ventana anti-replay | 2048 | Enlace y extremo a extremo |
| Vecinos por certificado | 24 | Tamaño de `Allowed_Neighbors` |
| Bloques por anuncio | 32 | Longitud máxima de un camino |
| Refresco de secuencia | 60 s; mínimo 15 s | Frecuencia de `Route_SeqNo` |
| Validez de una secuencia | 180 s | R15 |
| Aristas por destino | 256 | R18 |
| Desafío de frescura | 30 s de periodo, 5 s de espera, 1 s de lote | Obsolescencia máxima de 36 s |
| Testigos | n = 4, f = 1, q = 3 | Estado y hora |
| Ancla TPM | 24 h, 64 escrituras, mínimo 10 min | Ventana de rollback sin testigos |
| Espera tras FRÍO o rollback | 120 s | Antes de instalar rutas |
| Entropía | 512 bits estimados por lectura; DEGRADED 3600 s; resiembra 1024 llamadas o 60 s | Generador |
| Muestreo | Ventana de 1024, 1 de cada 16, 3 copias, 2 VOID por 64 ventanas | Pérdida por enlace |
| Penalización por pérdida | 200 con ≥ 1 %; 50 con ≥ 0,1 % | Coste |
| Histéresis de coste | 30 s | Mejora de coste |
| Informe de enlace | 1 s; caduca a los 3 s | Coste |
| Cuarentena de identificador E2E | 120 s | Reutilización |

## 11. Decisiones de seguridad, supuestos y propiedades no demostradas

### 11.1 Decisiones

| Decisión | Motivo | Coste aceptado |
| --- | --- | --- |
| Lo que un nodo dice de sí mismo no es prueba; valen los testigos con memoria propia y las preguntas con nonce | Un nodo comprometido firma lo que quiera sobre sí mismo | Más mensajes y un mínimo de cuatro vecinos |
| El coste de un enlace es el mayor de las dos vistas | Ningún extremo solo puede abaratarlo | Cualquiera puede encarecer su enlace |
| Cada bloque de ruta nombra a su destinatario y a su certificado | Impide truncar, recombinar y elegir certificado | Una firma por ruta y vecino; 184 bytes por salto |
| Lista de vecinos en el certificado, comprobada en el handshake y en cada ruta | Dos nodos coludidos no pueden inventar un enlace no autorizado | Cambiar la topología es reemitir certificados |
| Fallo cerrado ante entropía insuficiente, lista caducada u hora no autenticada | Mejor no hablar que hablar sin garantías | Una red aislada de la CA o de sus testigos pierde servicio |
| Sesión restringida en lugar de bloqueo total | Permite sincronizarse sin interbloqueo | Más estados que probar |
| Dos cotas de hora: permanente por quórum, revisable por listas | Un error de la CA debe poder corregirlo la CA | Dos fuentes que razonar |
| Ancla TPM espaciada y testigos, en lugar de una escritura TPM por cambio | Desgaste del chip | Ventana de rollback de hasta 24 h o 63 escrituras con el nodo aislado |
| Las marcas de tiempo son telemetría | Sin PHY especializado no hay cota de distancia | No se detectan relés ni derivaciones |
| Verificación Ed25519 propia y estricta | Las bibliotecas discrepan en casos límite | Código criptográfico propio que auditar |

### 11.2 Supuestos

- La CA es honesta, su clave no está comprometida y emite listas de vecinos que reflejan el cableado real.
- Como mucho f de los testigos de cada nodo son bizantinos, y los honestos conservan su almacenamiento.
- Al menos una de las dos fuentes de entropía es impredecible, y son independientes entre sí.
- El TPM incrementa sus contadores y no entrega la clave sellada.
- Las claves de sesión no salen de la memoria volátil.
- Las primitivas criptográficas se comportan como se espera de ellas.

### 11.3 Abierto, por severidad

| Severidad | Qué | Por qué |
| --- | --- | --- |
| CRITICAL | Fuente de entropía comprometida, dependiente o sobrestimada | No detectable por software |
| HIGH | No hay implementación independiente ni análisis formal de ningún handshake | Las dos implementaciones son del mismo autor |
| HIGH | Vecinos autorizados coludidos mienten sobre coste, revisión y adyacencia física | Sin solución criptográfica |
| HIGH | Más de f testigos maliciosos controlan estado y hora | Límite del modelo |
| HIGH | Nodo aislado: acepta lo caducado desde su cota y no detecta un rollback dentro de la ventana de anclas | Sin fuente externa no hay referencia |
| HIGH | Payloads de Noise IK sin definir: la identidad extremo a extremo no está ligada al certificado | Pendiente de especificar |
| HIGH | Durante GRACE se acepta a un revocado reciente | Decisión de disponibilidad |
| MEDIUM | Suplantar el identificador de un vecino en K-HELLO obliga a validar una cadena de certificados | L00 filtra por un dato sin autenticar |
| MEDIUM | Ventana de 36 s de coste obsoleto; hasta 1 h de cota de hora perdida en un reinicio; 10 min de ancla pendiente | Compromisos de coste |
| MEDIUM | Semilla de muestreo filtrada; declarar de más pocas tramas; descarte declarado como congestión | Garantías estadísticas o declarativas |
| MEDIUM | Un recibo no prueba almacenamiento | Límite del mecanismo |
| MEDIUM | Coste sin medir de firmas, desafíos, un MAC por trama y ChaCha20-Poly1305 en hardware | Necesita prototipo |
| MEDIUM | Un solo contador de tramas por dirección con varias fibras | Decisión de formato pendiente |
| MEDIUM | Sin mecanismo para revocar la raíz ni recuperarse del compromiso de una CA | Fuera del alcance actual |
| LOW | Dos convenciones de nonce; `Max_Path_Len` sin aplicar; reemisión de certificados al cambiar la topología | Aceptado |

### 11.4 Simulado: nada de esto se ha visto en hardware

TPM y sus contadores; sellado de claves; flash y escritura atómica; fuentes de entropía y su estimación; relojes, deriva y temporizadores; enlaces ópticos, fibras, FEC y pérdidas; marcas de tiempo; rendimiento de cualquier operación; redes de más de dos procesos; convergencia del encaminamiento.

## 12. Correspondencia entre especificación y código

La especificación está más completa que cualquiera de las dos implementaciones. Esta sección dice qué respalda cada parte y dónde difieren.

### 12.1 Qué implementa cada fichero

| Fichero | Contenido vigente | Contenido superado |
| --- | --- | --- |
| `kkuet_vectors.py` | Handshake Noise IK y `Split()`, contrastado con la biblioteca `noiseprotocol`; función de coste | Cabecera E2E de 12 bytes; cadena de rutas v1 |
| `kkuet_vectors_r2.py` | Verificación estricta de Ed25519 y sus 18 vectores; ventana anti-replay | Cadena v2; sondas con XOR |
| `kkuet_vectors_r3.py` | Reglas R13 a R18 sobre la cadena v3 | Handshake de enlace v1; sondas; `KKS1` |
| `kkuet_vectors_r4.py` | HMAC\_DRBG; desafío R19 a R21 al penúltimo firmante; cabecera E2E de 16 bytes e identificadores de sesión; simulación de distancia | `KKS2`; testigos sin recibo; muestreo sin compromiso |
| `kkuet_vectors_r5.py` | Anclas; checkpoint y recibo; crédito de entropía; desafío por salto con lotes; compromiso de semilla; análisis de certificados; trama por salto | Validación de certificados sin reloj ni revocación |
| `kkuet_vectors_r6.py` | Lista de revocación; registros previos; mensajes de control; handshake completo | Reloj de una sola cota; guión de interoperabilidad con el Go de R6 |
| `kkuet_vectors_r61.py` | Reloj de dos cotas; `KKS3`; estados de lista; revalidación; lista canónica; L00; ruta v4 y caché; paridad con Go | — |
| `gopeer/main.go`, `gopeer/strict.go` | Certificados, listas, reloj, handshake v2, tramas, anti-replay, fases, ruta v4 sin estado, mensajes 0x20 a 0x62, Ed25519 estricta | — |

Cada script reejecuta los anteriores al importarlos. El guión de interoperabilidad de R6 no puede ejecutarse contra el Go actual, que cambió de protocolo; su resultado está en `kkuet_vectors_r6.json`.

### 12.2 Paridad comprobada entre Python y Go

18 campos de derivación y cifrado; 18 vectores de Ed25519; 21 certificados (2 válidos y 19 defectuosos); 6 anuncios de ruta v4; un escenario de reloj; y 12 sesiones vivas por tubería con efímeras generadas por Go.

### 12.3 Diferencias conocidas

| Punto | Especificación | Python | Go |
| --- | --- | --- | --- |
| Momento del X25519 en el handshake | Tras L07 | Justo después de L00 | Tras L07 |
| Reglas de frescura R13 a R21 | Sobre el anuncio v4 | Sobre el formato v3 | No |
| `KKS3` | Con cadena de hashes, ligado a checkpoint y recibos | Sin cadena; los recibos se prueban con un estado de etiqueta | No |
| Testigos, generador aleatorio, muestreo, libros, transporte E2E | Especificados | Implementados por separado | No. Go usa el generador de su biblioteca |
| Petición de certificados | Cualquier nodo pide y responde | Solo responde | Solo pide |
| Temporizadores | Todos los de la sección 10 | Ninguno: el tiempo lo dicta el guión | Un registro de arnés adelanta el reloj |
| Tres copias de los mensajes de muestreo | Sí | Un indicador de pérdida | No |
| Escritura atómica; espera de 120 s tras FRÍO; intervalo mínimo de ancla dentro de `KKS3` | Sí | No | No |
| Sustitución de sesión tras reinicio | Sí | Sí | Una sesión por proceso |
| Mensajes 0x52 a 0x54 y 0x70 a 0x91 | Con número asignado | Cuerpos probados, nunca dentro de una trama | No |
| Trama 0x12 | Tipo reservado | Aceptada sin semántica | Aceptada sin semántica |

La trama 0x12 es un resto: el cambio de fase lo indica `Key_Phase` y ese tipo no hace nada. Debería eliminarse o definirse.

### 12.4 Reproducción

```
Python 3.13.18;  cryptography 50.0.1 (OpenSSL 4.0.2);  PyNaCl 1.6.2 y noiseprotocol 0.3.1 solo para contrastes de las rondas 1 y 2
Go 1.27.5;  golang.org/x/crypto en el commit 9fdfd38 de su repositorio;  golang.org/x/sys en cbc2f61

cd gopeer && go get golang.org/x/crypto && go build -o kkuetpeer . && cd ..     # el paquete ya trae go.mod
python3 kkuet_vectors_r61.py > salida_r61.json                                  # de medio minuto a dos minutos
```

Comprobado antes de entregar: el paquete descomprimido en un directorio limpio compila y produce un JSON idéntico al entregado. La compilación se hizo contra copias locales de esos dos commits; la orden `go get` no pudo ejecutarse en el entorno de trabajo, que no alcanza el proxy de módulos de Go, y por tanto no está probada.

Todas las semillas están en el código. Las claves son públicas y de prueba.

## 13. Encargo para el auditor externo

Se pide una auditoría adversarial del diseño y de las dos implementaciones, no una reproducción de los resultados entregados. Los JSON contienen resultados esperados escritos por el mismo autor que el código: son un punto de partida para desconfiar, no una verdad de referencia.

### Qué se entrega

- Este documento.
- Los siete scripts Python y sus JSON, y las fuentes Go.
- Versiones exactas e instrucciones de compilación y ejecución (sección 12.4).
- La tabla de decisiones y supuestos (sección 11) y la lista de lo simulado.
- Los documentos de las rondas 1 a 6, como historial.

### Qué se pide, por orden de valor

1. **Implementar desde el texto sin mirar el código.** Certificado, lista de revocación, handshake v2, trama por salto y anuncio v4, a partir de las secciones 1 a 6. Anotar cada punto donde haya que adivinar. Después, conectar esa implementación con `kkuetpeer` y con la referencia Python.
2. **Diseñar pruebas adversariales propias** contra los analizadores y las máquinas de estado: entradas malformadas, mensajes fuera de orden, repetidos o cruzados entre sesiones, y fuzzing diferencial entre Python y Go.
3. **Revisar los dos handshakes.** El de enlace es una construcción propia sin análisis formal; un modelo en Tamarin o ProVerif sería lo adecuado. En el de Noise IK falta definir los payloads.
4. **Atacar el modelo de testigos y de hora**, que comparten conjunto: qué consigue un atacante con f + 1 testigos, con un testigo y control del reloj local, o con acceso a la flash.
5. **Revisar la criptografía propia**: la verificación estricta de Ed25519 en Python y en Go no es de tiempo constante ni ha sido revisada por nadie más.
6. **Cuestionar las decisiones de la sección 11**, en especial el fallo cerrado ante listas caducadas, la ventana de rollback aceptada y la lista de vecinos como único freno a la colusión.

### Qué no hace falta auditar

El rendimiento, el hardware y la capa física: no existen. Tampoco el conector ni las capas K-PHY y O-PMD de KKUET 1.x, que este trabajo no ha tocado.

### Qué se espera recibir

Una lista de hallazgos con severidad, cada uno con una entrada o secuencia que lo reproduzca; la lista de ambigüedades encontradas al implementar; y una opinión sobre si el diseño merece un prototipo de dos nodos o debe volver al papel.
