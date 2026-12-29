# KKUET R6 — Reloj, revocación, vecinos autorizados e interoperabilidad

29 dic 2026

## 1. Resumen

La ronda 6 cierra los tres puntos del veredicto (reloj, revocación y autorización de vecinos), une los componentes en un solo intercambio de bytes y pone a hablar entre sí a dos programas distintos. No añade mecanismos nuevos salvo los imprescindibles: una declaración de hora firmada y el formato de lista de revocación.

Alcance asumido: el encargo detallado no llegó con el mensaje, solo el veredicto. He trabajado sobre lo que este pide: reproducir cada problema, corregirlo y entregar vectores verificables.

| Punto | Problema reproducido | Corrección | Queda abierto |
| --- | --- | --- | --- |
| Reloj | La ronda 5 acepta un certificado caducado con el reloj atrasado (T-01) | Cota inferior que no baja, hora por quórum de testigos, fecha de las listas de revocación | Nodo aislado sin ninguna fuente; dos testigos mentirosos |
| Revocación | La ronda 5 acepta un certificado revocado (S-01) | Formato KKUET\_SRL, número creciente, lista vigente obligatoria, cierre de sesiones activas | Política ante listas caducadas en particiones largas |
| Vecinos | Dos nodos coludidos declaran un enlace inexistente y se acepta (N-01) | Lista de vecinos obligatoria en el certificado, comprobada en el handshake y en cada anuncio | Vecinos autorizados que mienten sobre su enlace |
| Integración | La especificación estaba más cerrada que la unión entre piezas | Registros, CONFIRM, envoltorio de control; ruta, recibo, hora y revocación sobre una sesión real | Tipos de mensaje aún sin asignar |
| Segunda implementación | No existía ninguna | Un switch en Go con otra biblioteca criptográfica; 18 de 18 campos coinciden y 12 sesiones vivas se comportan como se espera | Es del mismo autor: no es independiente |

Entrega: `kkuet_vectors_r6.py`, `kkuet_vectors_r6.json` y `kkuet_peer.go`. 55 pruebas nuevas; las de las rondas 4 y 5 se reejecutan al importar sus scripts. Entorno: Python 3.13.18 con `cryptography` 50.0.1 sobre OpenSSL 4.0.2; Go 1.27.5 con `golang.org/x/crypto`; Linux x86\_64. Relojes, TPM y flash siguen siendo simulados.

## 2. Reloj

Cada nodo mantiene una cota inferior de la hora que nunca baja y que solo suben dos cosas: la hora acordada por un quórum de testigos y la fecha de emisión de una lista de revocación firmada por la CA. Con eso, un reloj atrasado deja de aceptar certificados caducados en cuanto el nodo tiene una fuente autenticada. Un nodo aislado y sin ninguna fuente sigue sin poder saberlo, y eso no tiene arreglo.

### Problema reproducido

T-01: certificado caducado hace 10 días, reloj local dos años atrasado, validador de la ronda 5. Resultado: aceptado.

### Especificación

```
Estado por nodo:
    Floor   cota inferior de la hora UTC. Se guarda en el estado persistente. Nunca disminuye.
    Est     hora estimada = hora del último quórum + tiempo monotónico transcurrido
    Modo    UNSYNCED (sin quórum desde el arranque) | SYNCED | HOLDOVER (más de 24 h desde el último quórum)

Hora(): max( RTC, Floor ) en UNSYNCED;  max( Est, Floor ) en los otros modos

Declaración de hora (168 bytes), firmada por un testigo, en respuesta a TIME_REQ( Nonce de 16 bytes ):
    "KKUET-TIME-v1" || 0x00×3 || Witness_ID (32) || Requester_ID (32) || Nonce (16) || UTC en segundos (8) || Ed25519 del testigo
    Válida si: 168 bytes, testigo en el conjunto de testigos, solicitante y nonce propios, firma estricta correcta.

Hora por quórum, con f = 1:
    hacen falta declaraciones válidas de al menos 2f + 1 = 3 testigos distintos
    se ordenan y se toma la (f + 1)-ésima menor, v
    Est = max( v, Floor );  Modo = SYNCED;  Floor = max( Floor, v − 300 )

Fecha de una lista de revocación aceptada:  Floor = max( Floor, Issued_At )

Validez de un certificado (sustituye a C16 y C17 de la ronda 5):
    Floor > Not_After                           → C17, en cualquier modo
    SYNCED u HOLDOVER:  Hora() − 300 > Not_After  → C17;   Hora() + 300 < Not_Before → C16
    UNSYNCED:           Hora() > Not_After        → C17;   Hora() < Not_Before       → C16
```

Por qué la (f + 1)-ésima menor: con 3 o más declaraciones y como mucho un testigo mentiroso, ese valor queda siempre entre dos horas honestas. Un solo testigo no puede ni atrasar ni adelantar.

`Not_Before` no sube la cota. En la auditoría inicial propuse usarlo y era un error: una CA puede emitir certificados posfechados, así que un `Not_Before` no prueba que esa hora haya llegado. Una lista de revocación sí lleva la fecha en que se emitió.

### Qué se garantiza

| Situación | Garantía |
| --- | --- |
| Reloj atrasado, al menos 3 testigos alcanzables y como mucho 1 mentiroso | Tras el quórum, los certificados caducados se rechazan (T-03, T-04) |
| Reloj atrasado, sin testigos, pero llega una lista de revocación reciente | Se rechaza lo caducado antes de su fecha de emisión (T-08) |
| Reloj atrasado, nodo aislado, sin ninguna fuente | **Ninguna.** Acepta lo caducado desde su cota (T-02) |
| Un testigo declara una hora futura | Sin efecto: ni rechaza lo válido ni envenena la cota (T-05) |
| Reloj local adelantado a mano | Rechazos temporales. La cota no se mueve y el quórum lo corrige (T-09) |
| Dos testigos mentirosos | **Ninguna.** Hora envenenada (T-06) |

### Pruebas ejecutadas

| Prueba | Situación | Resultado |
| --- | --- | --- |
| T-01 | Validador de la ronda 5, reloj atrasado | Acepta el caducado. Problema reproducido |
| T-02 | Reglas nuevas, nodo aislado | **Acepta.** Riesgo abierto |
| T-03 | Cuatro testigos honestos | SYNCED; C17 |
| T-04 | Un testigo declara la hora atrasada | SYNCED; C17 |
| T-05 | Un testigo declara 10 años de adelanto | Certificado válido aceptado; hora = la segunda menor |
| T-06 | Dos testigos declaran la hora atrasada | **Acepta el caducado.** Fuera del modelo |
| T-07 | Solo dos declaraciones | Insuficiente; sigue UNSYNCED |
| T-08 | Llega una lista de revocación con fecha real | C17 por la cota |
| T-09 | RTC cinco años adelantado; después quórum | C17; cota sin cambios; OK |
| T-10 | El quórum declara menos que la cota | La cota y la hora no bajan |
| T-11 | Declaración de un no testigo, con otro nonce, para otro solicitante, con firma rota | 0 de 4 aceptadas |
| T-12 | 24 h sin quórum; un segundo más | SYNCED; HOLDOVER, y la hora sigue avanzando |
| T-13 | Se valida un certificado | La cota no se mueve |

### Límites

- La hora depende del mismo conjunto de testigos que el estado. Quien controla dos testigos controla ambas cosas.
- En el arranque hay circularidad: para pedir la hora hace falta un enlace, y para validar el certificado del vecino hace falta la hora. Se resuelve validando primero con la cota y revalidando a todos los pares tras el primer quórum. Esa revalidación está probada en la lógica de revocación (I-10), no en la de hora.
- La deriva del oscilador en HOLDOVER no está modelada.
- La cota se guarda en el fichero de estado y hereda sus ventanas de rollback.

## 3. Revocación

KKUET\_SRL es una lista firmada por una CA con los números de serie que revoca, un número de versión creciente y una fecha de caducidad. Un nodo no valida ningún certificado sin tener una lista vigente de su emisor. No es una CRL de X.509.

### Problema reproducido

S-01: el validador de la ronda 5 acepta un certificado que la CA ha revocado, porque no tenía forma de saberlo.

### Estructura

| Desplazamiento | Longitud | Campo | Regla |
| --- | --- | --- | --- |
| 0 | 4 | Magia | ASCII `KKR1` |
| 4 | 1 | Versión | 1 |
| 5 | 3 | Reservado | Ceros |
| 8 | 32 | `Issuer_Key_ID` | SHA3-256 de la PK\_ID de la CA que firma |
| 40 | 8 | `SRL_Number` | uint64, creciente por emisor |
| 48 | 8 | `Issued_At` | Segundos UTC |
| 56 | 8 | `Next_Update` | Segundos UTC |
| 64 | 4 | `Count` | Número N de series, 0 a 65536 |
| 68 | 8 × N | Series | uint64 en orden estrictamente creciente |
| 68 + 8N | 64 | Firma | Ed25519 de la CA sobre `KKUET-SRL-v1` ‖ 0x00×4 ‖ bytes 0 a 67 + 8N |

Longitud total exacta: 132 + 8N. Una CA revoca los certificados que ella emitió: la intermedia, los de switch; la raíz, los de las intermedias.

### Reglas

```
Aceptar una lista:
    formato o longitud incorrectos                               → S01
    series no crecientes o repetidas                             → S02
    emisor desconocido                                           → S04
    firma incorrecta (verificación estricta)                     → S03
    nodo sincronizado e Issued_At > Hora() + 300                 → S07
    SRL_Number menor que el guardado                             → S05
    SRL_Number igual y contenido distinto                        → S06, equivocación de la CA: alarma
    en otro caso: guardar; Floor = max( Floor, Issued_At ); cambio crítico → ancla TPM;
                  revalidar a todos los pares con sesión y cerrar las de los revocados

Al validar cada certificado de una cadena, salvo la raíz (se añade a la sección 7 de la ronda 5):
    no hay lista de su emisor, o Hora() > Next_Update + 86400    → C24
    su número de serie está en la lista                          → C23

Al verificar un anuncio de ruta: el certificado de cada firmante debe pasar la validación completa → R8
```

Distribución: por tramas de control entre vecinos. SRL\_ADVERT anuncia emisor y número; quien tenga uno menor pide con SRL\_REQ y recibe SRL\_DATA. Cualquiera puede reenviarla porque la firma es de la CA. Un vecino malicioso puede retenerla; basta un vecino honesto para recibirla, y `Next_Update` limita cuánto dura el engaño.

Decisión de diseño que conviene confirmar: pasada la gracia de 24 h tras `Next_Update`, no se aceptan handshakes nuevos (S-08). En una partición larga respecto a la CA, los enlaces dejan de poder renovarse y la red aislada se apaga por tramos. Es la consecuencia de preferir no hablar con un revocado a seguir funcionando.

### Vector

Lista 5 de la intermedia, que revoca las series 2002 (el switch B) y 9999, 148 bytes:

```
4b4b5231 01 000000
6b27bb44fafffdea7edaa96b8593e69b9d137165930e5c6a082636ba736759c4      Issuer_Key_ID
0000000000000005 000000006b49d19c 000000006d3fad00 00000002
00000000000007d2 000000000000270f
03c0d2256476c8e18705e2035b44a6557f64619a5f8eef8361ffd84f73bc92b3
5a833021cc148c7c5172ef13b3593890b6dea0e1d19fbc5712dfc0e60338ab0f      Firma
```

### Pruebas ejecutadas

| Prueba | Situación | Resultado |
| --- | --- | --- |
| S-01 | Validador de la ronda 5 con un certificado revocado | Acepta. Problema reproducido |
| S-02 | Llega la lista 5 | Aceptada; B da C23; A sigue OK |
| S-03 | La misma aceptación, 700 s después de la carga inicial | 1 ancla TPM nueva |
| S-04 | Un vecino entrega la lista 4 | S05 |
| S-05 | Un bit cambiado; firmada por otra CA | S03; S03 |
| S-06 | Series desordenadas; repetidas; byte sobrante | S02; S02; S01 |
| S-07 | Sin lista de la intermedia | C24 |
| S-08 | En el límite de la gracia; un segundo después | OK; C24 |
| S-09 | La raíz revoca a la intermedia | C23 para sus certificados |
| S-10 | Otra lista 5 con otro contenido | S06 |
| S-11 | Lista fechada un año por delante, nodo sincronizado | S07; la cota no se mueve |
| S-12 | Anuncio de ruta A-B-C con B revocado | R8 |

### Límites

- La lista crece 8 bytes por certificado revocado y viaja entera. No hay listas incrementales.
- Si la clave de una CA se compromete, puede emitir listas con cualquier número y fecha. S07 solo frena fechas futuras en nodos sincronizados.
- Revocar la raíz no está contemplado: exige cambiar el almacén de confianza a mano.
- El rollback del almacén de listas se apoya en el ancla TPM de la ronda 5, con su intervalo mínimo de 10 min entre anclas.

## 4. Autorización de vecinos

La lista de vecinos del certificado pasa a ser obligatoria y se aplica en dos sitios: en el handshake, donde cada extremo debe figurar en la lista del otro, y en cada anuncio de ruta, donde cada par de firmantes consecutivos debe nombrarse mutuamente. Dos nodos coludidos ya no pueden inventarse un enlace que la CA no autorizó. Sí pueden seguir mintiendo sobre un enlace autorizado.

Es la versión con firma de «¿e ti de quen vés sendo?»: no basta con tener papeles, hay que constar como vecino de esa puerta.

### Problema reproducido

N-01: D y E, sin enlace entre ellos, declaran uno de coste 1. Con las reglas de la ronda 5, C lo acepta con métrica 101.

### Reglas

```
Extensión 0x01 Allowed_Neighbors: obligatoria en todo certificado de tipo 3. Valor: los Switch_ID autorizados,
    de 32 bytes cada uno, ordenados byte a byte. Lista vacía = sin vecinos.

L07 (handshake de enlace, tras validar el certificado del otro extremo):
    alguno de los dos certificados no lleva la extensión                        → L07 sin lista
    mi Switch_ID no está en su lista, o el suyo no está en la mía               → L07 no autorizado

R22 (anuncio de ruta, tras R1 a R18): sea S_0 .. S_k la lista de firmantes y R el receptor
    para cada par consecutivo (S_i, S_i+1), y para (S_k, R):
        cada uno debe figurar en la lista del certificado del otro; si no                → R22
```

R22 exige que el receptor tenga el certificado de todos los firmantes del camino, que es la misma exigencia de R8. Cómo llegan esos certificados sigue sin definirse.

Coste operativo: cambiar la topología es reemitir certificados. Un enlace nuevo entre X e Y exige un certificado nuevo para cada uno y revocar los anteriores. Cada vecino añade 32 bytes al certificado.

### Pruebas ejecutadas

Topología autorizada: A–B, B–C, C–D, C–E. M tiene certificado válido con lista vacía.

| Prueba | Situación | Resultado |
| --- | --- | --- |
| N-01 | D y E coludidos, reglas de la ronda 5 | Aceptado. Problema reproducido |
| N-02 | El mismo anuncio con R22 | R22: adyacencia D–E no autorizada |
| N-03 | Cadena legítima A–B–C | OK |
| N-04 | A y B, vecinos autorizados, declaran coste 1 entre ellos | **OK.** Riesgo abierto |
| N-05 | Handshake de A con B, con C y con M | OK; L07; L07 |
| N-06 | El certificado de A nombra a C y el de C no nombra a A | L07 |
| N-07 | Certificado sin la extensión | L07 |

### Límites

- La lista limita qué enlaces pueden declararse, no lo que se dice de ellos (N-04). Coste y distancia siguen siendo declaraciones de los dos extremos.
- Toda la autorización descansa en que la CA emita listas que reflejen el cableado real.
- Un túnel entre dos nodos autorizados como vecinos pero recableados por otro camino es indistinguible.

## 5. Integración

Los componentes de las rondas 3 a 5 quedan unidos en un único intercambio de bytes: registros previos a las claves, handshake v2 completo con CONFIRM, y mensajes de control dentro de tramas cifradas. Esto cierra cuatro de los puntos que la ronda 5 dejaba especificados y sin código.

### Registros previos a las claves

Antes de que existan claves, cada mensaje viaja como un registro: Tipo (1) ‖ Longitud (2, big-endian) ‖ Cuerpo.

| Tipo | Mensaje | Cuerpo |
| --- | --- | --- |
| 0x01 | HELLO\_I | 128 bytes |
| 0x02 | HELLO\_R | 128 bytes |
| 0x03 | CERT\_CHAIN | N (1) y N veces \[longitud (2) ‖ certificado\]. El propio primero, después sus emisores |
| 0x04 | AUTH | 64 bytes |
| 0x05 | CONFIRM | 32 bytes |

Orden: HELLO\_I, HELLO\_R, CERT\_CHAIN del iniciador, CERT\_CHAIN del respondedor, AUTH del iniciador, AUTH del respondedor, CONFIRM del iniciador, CONFIRM del respondedor.

**Regla nueva: cada extremo verifica el mensaje recibido antes de enviar el siguiente suyo.** La ronda 5 no lo decía. La implementación en Go, escrita a partir del texto, enviaba como respondedor su CONFIRM antes de comprobar el del iniciador; lo destapó la prueba X-11. Es el tipo de hueco que solo aparece al implementar dos veces.

Códigos añadidos al handshake: L04 se concreta en registro mal formado, versión distinta de 0x04, bytes reservados distintos de cero o rol que no corresponde al orden de los `Switch_ID`; L07 es la autorización de vecinos; L08 es una efímera que da un secreto de 32 ceros.

### Mensajes de control

Dentro de una trama 0x11, el texto en claro es: Tipo de mensaje (1) ‖ Cuerpo. Un mensaje por trama; la longitud la da la trama.

| Tipo | Mensaje | Cuerpo |
| --- | --- | --- |
| 0x20 | TIME\_REQ | Nonce (16) |
| 0x21 | TIME\_RESP | Declaración de hora (168) |
| 0x30 | SRL\_ADVERT | `Issuer_Key_ID` (32) ‖ `SRL_Number` (8) |
| 0x31 | SRL\_REQ | `Issuer_Key_ID` (32) |
| 0x32 | SRL\_DATA | La lista completa |
| 0x40 | ROUTE\_UPDATE | Anuncio de ruta v3 |
| 0x41 | ROUTE\_RESULT | Código (1) ‖ métrica (2). Mensaje de diagnóstico para pruebas |
| 0x50 | CKPT | Checkpoint (124) ‖ firma (64) ‖ n (1) ‖ f (1) ‖ n veces `Witness_ID` (32) |
| 0x51 | RECEIPT | Recibo (237) |

Un tipo desconocido se descarta y se cuenta. Quedan sin número asignado: consulta a testigos, desafíos de frescura y mensajes de muestreo.

### Pruebas ejecutadas, Python con Python

| Prueba | Situación | Resultado |
| --- | --- | --- |
| I-01 | Handshake completo con CONFIRM | OK; mismo identificador de sesión; claves de envío y recepción cruzadas iguales |
| I-02 | Un bit del CONFIRM cambiado | L06 |
| I-03 | K-HELLO con versión 3; con un byte reservado a 1 | L04; L04 |
| I-04 | CERT\_CHAIN con longitud declarada falsa | L01 |
| I-05 | El par está revocado | C23 |
| I-06 | M inicia un handshake con B | L07 |
| I-07 | Anuncio de ruta en una trama de control, con el identificador de la sesión viva | Aceptado, métrica 250 |
| I-08 | Checkpoint y recibo por tramas de control | Recibo válido |
| I-09 | Petición y declaración de hora por tramas de control | Declaración válida |
| I-10 | Llega una lista que revoca al par con la sesión activa | Sesión cerrada |

Estas diez pruebas usan la misma implementación en los dos extremos. Demuestran que las piezas encajan, no que otro equipo las entendería igual; para eso está la sección siguiente.

## 6. Segunda implementación e interoperabilidad

Hay dos programas distintos hablando KKUET entre sí por una tubería: la referencia en Python y un segundo switch escrito en Go a partir de la especificación. Completan el handshake en los dos roles, intercambian tramas cifradas, cambian de fase, se pasan una lista de revocación, un anuncio de ruta y una declaración de hora, y se rechazan cuando deben.

No es la segunda implementación independiente que pide el ingeniero jefe: las dos las he escrito yo, con la misma lectura de la especificación en la cabeza. Sirve para encontrar huecos del texto y errores de bytes, y encontró uno. No sustituye a otro equipo.

### Qué es distinto y qué no

| Aspecto | Python | Go |
| --- | --- | --- |
| Lenguaje | Python 3.13 | Go 1.27 |
| Ed25519, X25519, SHA-256, SHA3, HMAC | OpenSSL 4.0.2, vía `cryptography` | Biblioteca estándar de Go |
| ChaCha20-Poly1305 | OpenSSL | `golang.org/x/crypto` |
| Código compartido | Ninguno | Ninguno |
| Autor | El mismo | El mismo |
| Verificación estricta de Ed25519 | Sí | **No**: usa la verificación estándar de Go |
| Modelo de reloj de la sección 2 | Sí | **No**: compara con una hora fija de configuración |
| Cubre | Todo | Certificados, listas de revocación, vecinos, handshake v2, tramas, anti-replay, fases, cinco mensajes de control, verificación de recibo |

### Vectores recalculados

X-01: Go recibe las entradas del handshake (los dos K-HELLO, una efímera privada y la pública contraria), dos textos, tres certificados, dos listas de revocación, un checkpoint y su recibo, y recalcula por su cuenta. Coinciden 18 campos de 18: hash del handshake, PRK, cinco claves, identificador de sesión, los dos CONFIRM, la clave de la fase 1, dos tramas cifradas completas, tres hashes de certificado, tres veredictos de validación, el identificador del checkpoint, la validez del recibo y la lectura de la lista.

```
HELLO_I  = 01040001 c2d2a86c4e59dff1707fb5eb50aa1d96c40912180e99c81759510851ffe4e922 0000000000000029
           0bbe323552ea8009de531dc0c53da4e3 58bdaf2efbb9a7c2ff414852d8545e6709cd57dfde1c06698def313379e30208
           5e8a7d6dacc3f611eac42091dbe3c8c9c4899ce63370e9a957103913486e77ea 00000000
HELLO_R  = 02040004 c8e0c7e51c5edc1fcb15cf9bebf85b10cced5fef695669a9d9a2128eac2e8cf3 0000000000000011
           4570f065ceddae06a5721d997d25f750 9bd0573a1172ad938c33918d7a7e621a271bb0ffd788e84531a123831c113946
           ad1df3015efae722a38dc5ba53441e4f040e8f5b14eb3cd028e914150cb0bc09 00000000
Efímera privada del iniciador = 59487827e2e9beac5961fe63e8e1ffb1e4f31882b454813f453f304715b69080
TH        = 77612bdd76fd659a4b937dee435d34e05fc73095d2fd951efd5495039016c3c9
k_enc_i2r = 242066565e6bac23ea80ed7c133a66a9db5a8a8285151af5e53721e23c5f23a7
CONFIRM_I = 7df28dc438f802a2602f6adfa15ffdfcb015a9f0ca5db61febd1e999dda3eb7a
CONFIRM_R = 46f1a3f153d405be70daab420d0c49d7daa687e79ba44b5c4afb30fe5491efc9
K[i2r][1] = 45d26f925250367f6b7df157ba6f7550236c674f1dc2c82a476d4f6b743ce166
Link_Session_ID = cf7820edbc7e53d87dc37b2674de0333
Trama de datos, fase 0, contador 0, "KKUET R6 frame 0":
  100000100000000000000000d36cc514ce9c5ff09e28da77398213e1e5e910400ca14b77fe26118bd7ca903b
```

Entrada completa y ambas salidas en el JSON, bajo `vector_r6`.

### Sesiones vivas

En estas pruebas Go genera su efímera y su nonce con su propio generador aleatorio, así que no hay vector que copiar: o las dos implementaciones derivan lo mismo, o no se entienden.

| Prueba | Situación | Resultado |
| --- | --- | --- |
| X-02 | Python iniciador, Go respondedor; una trama de datos | Handshake OK; Go devuelve el eco cifrado y Python lo descifra |
| X-03 | Python pasa a la fase 1 | Go la acepta y responde en fase 1; Python avanza |
| X-04 | Python envía la lista de revocación 2 | Go la valida y anuncia el número 2 |
| X-05 | Anuncio de ruta firmado por Python con el identificador de la sesión; otro con el identificador a cero | Go: código 0 y métrica 250; código 12 |
| X-06 | Petición de hora | Python verifica la declaración firmada por Go |
| X-07 | Trama repetida; trama con un bit cambiado; mensaje de control desconocido | Go cuenta un error de cada tipo y no responde; ambos informan del mismo identificador de sesión |
| X-08 | Roles invertidos: Go iniciador | Handshake OK y eco |
| X-09 | Go tiene una lista que revoca a su par | Go corta: C23 |
| X-10 | M, con lista de vecinos vacía, inicia con Go | Go corta: L07 |
| X-11 | CONFIRM de Python con un bit cambiado | Go corta: L06, sin enviar el suyo |
| X-12 | Llega a Go, con la sesión activa, una lista que revoca a su par | Go cierra la sesión |
| X-13 | El reloj de Python está pasado `Not_After` | Python rechaza: C17 |

### Qué encontró la segunda implementación

- **Un hueco de la especificación**: el orden entre verificar y responder en el handshake (sección 5). Corregido en el texto y en Go.
- **Un error del guión de prueba**: el vector no llevaba la lista de revocación de la raíz y Go respondía C24 donde yo esperaba OK. Go tenía razón.
- **Ningún desacuerdo de bytes** en hashes, derivación de claves, nonce, AAD o formatos. Eso dice que el texto de las secciones 7 y 8 de la ronda 5 es implementable por mí dos veces; no dice que lo sea por otra persona.

### Cómo reproducirlo

```
go mod init kkuetpeer && go get golang.org/x/crypto && go build -o gopeer/kkuetpeer kkuet_peer.go
python3 kkuet_vectors_r6.py > kkuet_vectors_r6.json
```

El script busca el binario en `gopeer/kkuetpeer` o en la variable `KKUET_GO_PEER`. Sin él, el grupo X queda marcado como no ejecutado. En esta sesión la biblioteca de Go se obtuvo clonando su repositorio, no con `go get`.

## 7. Hallazgos abiertos y lo que sigue sin código

Las 55 pruebas de esta ronda dan lo que la especificación predice; en 3 predice que el ataque funciona. Seis fallaron en la primera ejecución y están anotadas en el JSON: cinco predicciones o guiones míos mal hechos, y el hueco de especificación de X-11.

### Abiertos por severidad

| Severidad | Hallazgo | Evidencia | Por qué sigue abierto |
| --- | --- | --- | --- |
| CRITICAL | Fuente de entropía comprometida, dependiente o sobrestimada | Ronda 5 | Exige hardware real |
| HIGH | No existe una implementación independiente | Sección 6 | La de Go es del mismo autor |
| HIGH | Nodo aislado con reloj atrasado acepta certificados caducados | T-02 | Sin fuente autenticada no hay forma de saber la hora |
| HIGH | Más de f testigos maliciosos controlan a la vez estado y hora | T-06; ronda 5 | Límite del modelo; ahora un solo conjunto de testigos sostiene dos cosas |
| HIGH | Vecinos autorizados coludidos mienten sobre coste, distancia y revisión | N-04 | Sin solución criptográfica |
| HIGH | Distribución de certificados de los firmantes de un camino | R8, R22 | No definida. Sin ella, R22 no puede aplicarse a caminos largos |
| HIGH | Rollback con el nodo aislado dentro de la ventana entre anclas | Ronda 4 | Aceptado para el prototipo |
| MEDIUM | Tras la gracia de 24 h de una lista caducada, la red aislada de la CA deja de renovar enlaces | S-08 | Decisión de diseño por confirmar |
| MEDIUM | La implementación en Go no aplica Ed25519 estricta ni el modelo de reloj | Sección 6 | Sin escribir |
| MEDIUM | Compromiso de la clave de una CA | Sección 3 | Fuera del alcance del protocolo |
| MEDIUM | Ventana de 36 s de coste obsoleto; semilla de muestreo filtrada; coste sin medir | Ronda 5 | Sin cambios |
| LOW | Cambiar la topología exige reemitir y revocar certificados | Sección 4 | Coste operativo aceptado al adoptar la lista |

### Cerrado en esta ronda respecto a la lista de la ronda 5

- CONFIRM y L06, y la comprobación de versión, reserva y rol en K-HELLO: con código y prueba en las dos implementaciones.
- Las claves del sentido respondedor a iniciador: derivadas y usadas en tráfico real en ambos sentidos.
- El envoltorio binario de los mensajes de control y de los registros previos a las claves.
- La integración de recibos, anuncios de ruta, hora y revocación con la sesión de enlace real, en lugar de etiquetas.

### Especificado y sin código

- SRL\_REQ y el flujo completo de anuncio, petición y entrega de listas. Solo está probada la entrega directa.
- La revalidación de pares tras el primer quórum de hora.
- Tipos de mensaje para la consulta a testigos, los desafíos de frescura y el muestreo.
- Todos los temporizadores: cambio de fase, handshake completo, desafíos, resiembra y HOLDOVER con deriva.
- La persistencia real de la cota de hora y del almacén de listas en el fichero de estado.
- En Go: cadena de rutas de más de un bloque, recibos como emisor, y todo lo de las rondas 4 y 5 que no es formato de enlace.

### Siguiente paso que propongo

Coincido con el veredicto: no más capas. Lo que queda por decidir en papel es poco: la política ante listas caducadas y la distribución de certificados de camino. Lo demás ya no se resuelve escribiendo. Se resuelve dándole estos documentos y los vectores a alguien que no sea yo, sin el código, y viendo dónde se atasca.
