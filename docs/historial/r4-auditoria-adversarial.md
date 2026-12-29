# KKUET R4 — Especificación y auditoría adversarial

29 dic 2026

## 1. Resumen ejecutivo

La ronda 4 corrige las dos prioridades (claves efímeras y rollback del estado) en la implementación de referencia, rediseña frescura, sondas e identificadores, y declara no viable con el diseño actual la garantía de distancia física. Nada está validado en hardware ni por una segunda implementación.

- **Claves efímeras.** `hedged_eph` queda eliminada. Las efímeras salen de un HMAC\_DRBG con dos fuentes, pruebas de salud y fallo cerrado. Una fuente maliciosa bien disfrazada sigue siendo indetectable.
- **Rollback.** El caso de la ronda 3 se detecta con testigos honestos o con un ancla TPM posterior. Aislado y dentro de la misma ancla, no. El TPM recibe una escritura por arranque y una por ancla, no por cambio de ruta.
- **Distancia.** No se puede demostrar una fibra directa. Se define una garantía menor, que exige un PHY especializado: detectar un alargamiento del camino mayor que un margen, entre extremos honestos.
- **Frescura.** El receptor desafía al firmante con un nonce. Cierra el caso de la revisión oculta si el firmante es honesto; queda una ventana de 30 s y nada frente a colusión.
- **Sondas.** Muestreo del tráfico real con revelación diferida, tokens y acuse de 128 bits. La contabilidad de tráfico localiza un enlace, no un culpable.
- **Identificadores.** 64 bits con prefijo de arranque.
- **Propuestas de Gemini.** XOR y Bloom, rechazados como garantía; cadena de hashes sola, insuficiente; checkpoints con vecinos, adoptados con evidencia persistente y quórum; tiempo de vuelo dentro del identificador, sustituido por los parámetros declarados; sondas en tráfico real, adoptadas en forma de revelación diferida.

Se ejecutaron 80 pruebas; todas dan lo que la especificación predice, y en 14 de ellas lo que predice es que el ataque funciona. La especificación va por delante del código en ocho puntos, listados en la sección 7.

Este documento cubre solo lo que cambia en la ronda 4. Noise IK, la cadena de rutas v3, la verificación estricta de Ed25519, el coste bilateral y el handshake de enlace siguen definidos en el documento de las rondas 1 a 3.

## 2. Problemas encontrados, severidad y estado

Estados: **Cerrado en referencia** significa que una prueba ejecutada cubre la propiedad en el código Python, no en hardware. **Mitigado con condiciones** significa que la propiedad solo se cumple bajo los supuestos indicados.

| N.º | Problema | Severidad | Estado | Pruebas |
| --- | --- | --- | --- | --- |
| 1 | `hedged_eph` se presentaba como protección y no aporta secreto | CRITICAL | Retirada. Sustituto especificado; mitigado con condiciones: sin CAVP y sin fuente real | G1-01 a G1-13 |
| 2 | Fuente de entropía comprometida que pasa las pruebas de salud | CRITICAL | Abierto | G1-09 |
| 3 | Rollback del estado dentro del mismo arranque | HIGH | Mitigado con condiciones: testigo honesto con evidencia, o ancla posterior | G4-02, G4-05, G4-07, G4-09 |
| 4 | Rollback con el nodo aislado, o con más de f testigos maliciosos | HIGH | Abierto | G4-04, G4-06, G4-08, G4-10 |
| 5 | La adyacencia física no es demostrable | HIGH | No resoluble con el diseño actual. Garantía limitada definida, pendiente de PHY | G2-01 a G2-09 |
| 6 | Revisión antigua aceptada por quien no vio la nueva | HIGH | Cerrado en referencia si el firmante es honesto. Ventana de 30 s | G3-02 a G3-06, G3-09 |
| 7 | Firmante y vecino coludidos sobre la revisión | HIGH | Abierto | G3-07 |
| 8 | El receptor de un enlace distingue las sondas del tráfico | HIGH | Rediseñado. Cerrado en referencia; coste en hardware sin medir | G5-07, G5-08 |
| 9 | El cifrado por salto no tiene especificación binaria | HIGH | Abierto. No abordado | Ninguna |
| 10 | Formato y validación de certificados sin definir | HIGH | Abierto. No abordado | Ninguna |
| 11 | Resumen XOR o filtro de Bloom usados como garantía de estado | MEDIUM | Rechazados | G3-13, G3-14 |
| 12 | Cadena de hashes sin ancla externa | MEDIUM | Insuficiente por sí sola; se usa con ancla y testigos | G4-03 |
| 13 | Con 3 testigos y f = 1, uno solo impide confirmar | MEDIUM | Documentado. Requisito: 4 testigos | G4-11, G4-11b |
| 14 | Identificador de sesión de 32 bits sin margen ante fallos de la tabla o reinicios | MEDIUM | Cerrado en referencia con 64 bits y prefijo de arranque | G6-01 a G6-08 |
| 15 | La contabilidad no puede atribuir una pérdida a un nodo | MEDIUM | Inherente. Documentado; no se atribuye | G5-12, G5-13 |
| 16 | Ocho reglas de la especificación sin código | MEDIUM | Abierto | Sección 7 |
| 17 | Un HMAC-SHA256 por trama no es realista a velocidad de línea | MEDIUM | Abierto. Falta elegir y analizar la primitiva real | Ninguna |
| 18 | `Block_Count` y `Flags` del anuncio no entran en la firma | LOW | Sin impacto hoy. Cualquier uso futuro de `Flags` obliga a firmarlo | G8-02, G8-03 |
| 19 | El contador E2E viaja en big-endian y entra en el nonce en little-endian | LOW | Se mantiene, porque el nonce lo fija Noise. Fuente previsible de errores de implementación | Vectores |
| 20 | El prefijo de arranque se repite cada 65 536 arranques | LOW | Límite declarado | G6-08 |
| 21 | Tres familias de hash en el diseño (SHA-256, SHA-512 dentro de Ed25519, SHA3-256 para `Switch_ID`) | INFORMATIONAL | Sin cambio. Coste de hardware | Ninguna |
| 22 | Las 16 etiquetas de dominio caben en 16 bytes y son distintas | INFORMATIONAL | Verificado | G8-01 |

## 3. Decisiones de diseño y justificación

El principio común de esta ronda es el de las vecinas en la ventana: lo que un nodo dice de sí mismo no vale como prueba, y lo que recuerda él solo se puede borrar. Vale lo que recuerdan otros, con memoria propia, y lo que se le pregunta por sorpresa.

| Decisión | Justificación | Alternativa descartada |
| --- | --- | --- |
| Efímera = salida directa del DRBG | Cualquier mezcla con datos públicos aparenta más seguridad de la que hay | Hash de contadores (ronda 3) |
| Dos fuentes y fallo cerrado | Sin entropía es preferible no hablar a hablar con claves previsibles | Seguir con una fuente desde el arranque |
| Huella de la semilla guardada | Es lo único que detecta una fuente que repite entre arranques | Confiar en `Boot_Counter` para la distinción |
| Vecinos como testigos con memoria propia | El rollback borra la memoria del nodo; no puede borrar la de sus vecinos | Devolver al nodo un hash que él mismo firmó y guarda |
| Ancla TPM espaciada | Acota la ventana sin red con pocas escrituras | Escritura TPM por cada cambio: segura pero costosa. Sigue siendo la opción si el chip lo permite |
| Estado PROVISIONAL en lugar de bloqueo | Si todos reinician a la vez, nadie puede esperar a nadie | Exigir quórum para arrancar |
| Desafío con nonce al firmante | Convierte “ocultar” en “bloquear”, y bloquear retira la ruta | Caducidad con hora absoluta: depende de relojes sin resolver |
| Resumen por hash solo como pista | Avisa de diferencias; deciden las firmas | XOR y Bloom como evidencia |
| Muestreo revelado después | El receptor no puede favorecer lo que no sabe que se audita | Sondas marcadas, aunque vayan cifradas |
| Penalizar solo con medida propia sobre el enlace propio | Un libro ajeno es una declaración; un descuadre no señala a un culpable | Atribuir al vecino la pérdida extremo a extremo |
| Identificador con prefijo de arranque | Propiedad por construcción en lugar de por probabilidad | 32 bits con comprobación; 64 bits puramente aleatorios |
| Parámetros de distancia dentro del identificador de enlace | Ambos extremos deben calcular lo mismo; una medida no lo permite | Tiempo de vuelo medido dentro del identificador |

### Propuestas de Gemini, una a una

| Propuesta | Veredicto | Motivo |
| --- | --- | --- |
| Ligar el identificador de enlace a un margen de tiempo de vuelo | Adoptada en parte | Se ligan los parámetros declarados, no la medida. No da prueba a terceros |
| XOR o filtros de Bloom para revisiones | Rechazada como garantía | XOR manipulable por álgebra lineal (ejecutado). Bloom con falsos positivos y saturable |
| Cadena de hashes y checkpoints firmados compartidos con vecinos | Adoptada con cambios | La cadena sola no detecta nada. Los vecinos deben guardar la evidencia en su propia flash, y hace falta quórum |
| Sondas integradas en tráfico real con tokens cifrados | Adoptada en otra forma | Cifrar la marca no la oculta al receptor, que tiene la clave. Funciona si no hay marca y la selección se revela después |
| Contabilidad de bytes entre saltos | Adoptada como alarma | Localiza enlaces con descuadre. No atribuye culpa ni distingue congestión |
| Identificadores de 64 bits como mínimo | Adoptada | Con prefijo de arranque |

## 4.1 Entropía, DRBG y claves efímeras

La clave efímera es la salida directa de un HMAC\_DRBG sembrado con dos fuentes de entropía independientes. Si no hay entropía suficiente, no hay handshake. La función `hedged_eph` de la ronda 3 queda eliminada: mezclar contadores públicos no añade secreto (prueba G1-08).

### Especificación

| Elemento | Regla |
| --- | --- |
| Generador | HMAC\_DRBG de NIST SP 800-90A con SHA-256 |
| Fuentes | Dos, independientes entre sí. **Dependencia de hardware:** cuáles son (por ejemplo el generador del TPM y un TRNG del SoC o la FPGA) y cuánta entropía dan hay que medirlo en el equipo real |
| Lectura | 1024 bytes brutos por fuente en la instanciación y en cada resiembra |
| Pruebas de salud por lectura | Lectura completa; bloque distinto del anterior; prueba de repetición con corte 5; prueba de proporción adaptativa con ventana 512 y corte 25 |
| Entrada de entropía | SHA-256(bruto A) ‖ SHA-256(bruto B), 64 bytes |
| Nonce | SHA-256(“nonce” ‖ bruto A ‖ bruto B)\[0..15\] |
| Personalización | `KKUET-DRBG-v1` rellenada a 16 bytes ‖ `Switch_ID` ‖ BE32(`Boot_Counter`). Solo separa dominios. No cuenta como entropía |
| Huella de semilla | SHA-256(`KKUET-SEEDFP-v1` rellenada ‖ bruto A ‖ bruto B)\[0..15\]. Se guardan las 16 últimas en el estado persistente; una coincidencia impide arrancar el generador |
| Resiembra | Cada 1024 llamadas, y como mucho cada 60 s, con lecturas nuevas de ambas fuentes |
| Clave efímera | `generate(32)` sin ninguna transformación posterior |
| Guarda de repetición | En memoria, el hash de cada efímera emitida en el arranque. Una repetición lleva a FAIL |

Los cortes 5 y 25 salen de declarar 6 bits de entropía por byte y una tasa de falsa alarma de 2⁻²⁰, según las fórmulas de SP 800-90B. El valor 6 es un parámetro de ejemplo, no una medida.

### Estados y comportamiento

| Estado | Cuándo | Qué hace el nodo |
| --- | --- | --- |
| OK | Ambas fuentes pasan | Normal |
| DEGRADED | En una resiembra falla una fuente y la otra pasa | Sigue generando con la fuente sana. Alarma. No se permite instanciar así |
| FAIL | Falla la instanciación, fallan ambas fuentes en una resiembra, semilla repetida o efímera repetida | No inicia ni responde handshakes, no genera nonces ni identificadores. Las sesiones ya establecidas siguen cifrando, porque el transporte usa contadores, hasta su límite de renovación. Un handshake a medias se aborta y sus secretos se borran |

```
efímera():
    si estado = FAIL: error ENTROPY_FAIL
    si llamadas >= 1024: resembrar()            # puede llevar a DEGRADED o FAIL
    k = DRBG.generate(32)
    si SHA-256(k) ya emitido en este arranque: estado = FAIL; error ENTROPY_FAIL
    registrar SHA-256(k); devolver k
```

### Pruebas ejecutadas

| Prueba | Fuente simulada o ataque | Resultado |
| --- | --- | --- |
| G1-01 | Dos fuentes sanas | OK |
| G1-02 | Fuente bloqueada en el arranque | FAIL; no se genera efímera |
| G1-03 | Fuente atascada en un valor | FAIL por prueba de repetición |
| G1-04 | Fuente con 2 bits variables por byte | FAIL por prueba de repetición |
| G1-04b | Un byte de cada cuatro fijo, sin rachas | FAIL por proporción adaptativa |
| G1-05 | Lectura de 1023 bytes en lugar de 1024 | FAIL |
| G1-06 | Mismos bytes de semilla en dos arranques, con huella guardada | FAIL |
| G1-07 | Misma semilla en dos arranques, conocida por el atacante | Claves distintas, pero el atacante las predice |
| G1-08 | `hedged_eph` con entrada conocida | El atacante la predice |
| G1-09 | Fuentes deterministas que pasan las pruebas de salud | **OK, y el atacante predice la efímera.** Riesgo abierto |
| G1-10 | Fallo total durante una sesión activa | Handshake nuevo bloqueado; la sesión activa sigue cifrando |
| G1-11 | Fallo de una fuente en la resiembra | DEGRADED; sigue generando |
| G1-12 | Estado del generador restaurado a un valor anterior | FAIL por efímera repetida |
| G1-13 | Fallo entre dos pasos de un handshake | Abortado |

Vector determinista, con fuentes `random.Random('A-41')` y `random.Random('B-41')` que solo sirven para reproducir: primera efímera `33e4079b04ea155efd84dd9c5414fb0322eb239af50077f71671c213544ad65d`.

### Qué no está probado

- La implementación de HMAC\_DRBG no se ha contrastado con los vectores oficiales CAVP. Es obligatorio antes de usarla.
- Ninguna fuente física se ha medido. Las pruebas de salud detectan fallos groseros, no una fuente mediocre ni una maliciosa.
- La guarda de repetición no detecta una máquina clonada que corre en otro proceso.

## 4.2 Estado persistente: ancla TPM y testigos

El rollback dentro del mismo arranque se detecta por dos vías independientes: un contador ancla en el TPM, que acota la ventana sin red, y los vecinos como testigos, que guardan en su propia flash el último checkpoint firmado. Con testigos honestos alcanzables se detecta; aislado y dentro de la misma ancla, no.

Una cadena de hashes sola no sirve: un fichero antiguo es un prefijo válido de la cadena (prueba G4-03). Hace falta que alguien de fuera recuerde la cabeza.

### Formatos

Fichero de estado v2:

```
"KKS2" || Boot_Counter (4) || Write_Index (4) || Anchor_Counter (4) || Prev_Chain_Hash (32) || N (4)
       || N × ( Target_Switch_ID (32) || época máxima vista (8) ) || HMAC-SHA256 (32)

State_Hash        = SHA-256( fichero sin el HMAC )
State_Chain_Hash  = SHA-256( "KKUET-STCH-v1" || 0x00×3 || Prev_Chain_Hash || State_Hash )
Checkpoint (92)   = "KKUET-CKPT-v1" || 0x00×3 || Switch_ID (32) || Boot_Counter (4) || Write_Index (4) || Anchor_Counter (4) || State_Chain_Hash (32)
Firma             = Ed25519( SK_ID del nodo, Checkpoint )
```

La clave del HMAC está sellada por el TPM. **Dependencia de hardware:** sellado, contador de arranque y contador ancla son funciones del TPM no ejercitadas aquí.

### Reglas

| Elemento | Regla |
| --- | --- |
| `Boot_Counter` | Contador NV. Una escritura por arranque |
| `Anchor_Counter` | Contador NV. Se incrementa como mucho una vez cada `T_ANCHOR` (provisional: 24 h) y solo si el estado cambió. El fichero siguiente lleva el valor nuevo |
| `Write_Index` | Empieza en 1 en cada arranque y sube con cada escritura del fichero |
| Orden de escritura | Primero el fichero en flash, confirmado; después se envía el checkpoint |
| Testigos | Todos los vecinos con sesión de enlace viva. Cada uno guarda en su flash el checkpoint de mayor (`Boot_Counter`, `Write_Index`) de cada vecino, con su firma |
| Quórum | q = ⌈(n + f + 1) / 2⌉, con n testigos y hasta f maliciosos. Una escritura está confirmada con q acuses |
| Equivocación | Dos checkpoints distintos con el mismo índice: el testigo conserva ambos y da la alarma |

```
cargar(fichero):                                  # antes de incrementar Boot_Counter
    sin fichero o HMAC incorrecto                 → FRÍO
    Boot_Counter del fichero ≠ TPM                → FRÍO
    Anchor_Counter del fichero ≠ TPM              → ROLLBACK DETECTADO
    pedir a cada testigo su checkpoint guardado; descartar los que no lleven mi firma válida
    si algún testigo guarda un (Boot, Write_Index) mayor que el del fichero → ROLLBACK DETECTADO
    si respuestas válidas ≥ q                     → CONFIRMADO
    en otro caso                                  → PROVISIONAL
```

| Veredicto | Comportamiento |
| --- | --- |
| CONFIRMADO | Normal |
| PROVISIONAL | Usa el estado local, con alarma. Vuelve a consultar cuando aparezcan testigos. No bloquea el arranque: así no hay interbloqueo si todos reinician a la vez |
| ROLLBACK DETECTADO, FRÍO | Alarma. Durante 120 s no instala rutas; después instala, por destino, la época más alta que haya visto de cualquier vecino. El contenido perdido no se recupera: los testigos guardan el hash, no el estado |

### Pruebas ejecutadas

| Prueba | Situación | Resultado |
| --- | --- | --- |
| G4-01 | Reinicio sin ataque, 3 testigos honestos | CONFIRMADO |
| G4-02 | Rollback a la escritura 1 del mismo arranque (la prueba 05 de la ronda 3) | Detectado por testigo |
| G4-03 | Solo cadena de hashes | El fichero antiguo es internamente válido |
| G4-04 | Rollback, ningún testigo alcanzable | **PROVISIONAL.** No detectado |
| G4-05 | Rollback anterior a la última ancla, sin testigos | Detectado por el ancla |
| G4-06 | Rollback posterior a la última ancla, sin testigos | **PROVISIONAL.** No detectado |
| G4-07 | Todos los testigos reinician a la vez; su flash persiste | Detectado |
| G4-08 | Los testigos pierden su flash | **PROVISIONAL.** No detectado |
| G4-09 | n = 3, un testigo acusa pero conserva solo lo antiguo | Detectado gracias a los otros dos |
| G4-10 | Los tres testigos conservan solo lo antiguo | **CONFIRMADO, erróneamente** |
| G4-11 | n = 3, un testigo devuelve un checkpoint falsificado | Falsificación descartada, pero PROVISIONAL: quedan 2 respuestas de 3 necesarias |
| G4-11b | Lo mismo con n = 4 | CONFIRMADO |
| G4-12 | El nodo firma dos estados con el mismo índice | El testigo declara equivocación |
| G4-13 | Dos de tres testigos no responden al escribir | Ninguna escritura queda confirmada |
| G4-14, G4-15 | Fichero alterado; fichero de otro arranque | FRÍO |
| G4-16 | 1 arranque, 3 cambios de estado, 1 ancla | 2 escrituras NV |

### Coste operativo y límites

- TPM: una escritura por arranque más una por `T_ANCHOR`. No depende del número de cambios de ruta. Bajar `T_ANCHOR` acorta la ventana no detectable sin testigos y gasta más escrituras; la resistencia del chip hay que comprobarla.
- Red: un checkpoint de 156 bytes con firma por cada escritura y vecino, y una verificación de firma en cada testigo.
- Con f = 1 hacen falta 4 testigos para tolerar uno caído o malicioso. Con 3, uno solo impide confirmar (G4-11). Un switch con dos vecinos no alcanza ninguna tolerancia.
- La evidencia del testigo vive en su fichero de estado, protegido por este mismo mecanismo. Es recursivo: un testigo con rollback pierde la evidencia de sus vecinos.

## 4.3 Distance bounding y garantía física limitada

Con el diseño actual no es viable garantizar que dos switches estén unidos por una fibra directa. Lo que sí puede ofrecerse es más limitado: entre dos extremos honestos, detectar que el camino óptico se ha alargado más que un margen respecto a la longitud medida en la puesta en servicio. No detecta derivaciones pasivas, ni relés más cortos que el margen, ni nada cuando los dos extremos están coludidos.

### Por qué no hay garantía de distancia

| Límite | Consecuencia |
| --- | --- |
| El tiempo de proceso del que responde no se puede verificar desde fuera | La cota de distancia tiene una holgura igual a ese tiempo. Con 20 ns nominales, un nodo más rápido puede estar 2,04 m más lejos (G2-07) |
| Una trama normal atraviesa serializador, codificación, FEC y MAC antes de poder responderse | Holgura de microsegundos: 1 µs equivale a 102 m de fibra; 10 µs, a 1 km |
| Una derivación pasiva no añade retardo | Indetectable por tiempo de vuelo (G2-04) |
| El veredicto lo emiten los dos extremos del enlace | Si ambos mienten, no hay verificador honesto (G2-08) |

Holgura de distancia según la incertidumbre temporal, con índice de grupo 1,468:

| Incertidumbre | Fibra indistinguible |
| --- | --- |
| 1 ns | 0,10 m |
| 10 ns | 1,02 m |
| 100 ns | 10,2 m |
| 1 µs | 102 m |
| 10 µs | 1021 m |

### Qué hardware haría falta

| Nivel | Qué exige | Holgura esperable | Estado |
| --- | --- | --- | --- |
| 0. Marcas de tiempo en la MAC sobre tramas normales | Lo previsto hasta ahora | Microsegundos: cientos de metros | Solo sirve como alarma frente a la línea base |
| 1. Intercambio rápido de bits por debajo del FEC | Lógica propia en FPGA o ASIC a nivel de PCS/PMA, con un símbolo o conjunto ordenado reservado y respuesta combinacional | Decenas de nanosegundos: metros | **Requiere PHY especializado.** No existe en el diseño |
| 2. Resolución por debajo del nanosegundo | Medida de fase del reloj recuperado, calibración de transceptores | Decímetros | Fuera de alcance; no lo he evaluado |

Las cifras de holgura son órdenes de magnitud por cálculo. No he medido ningún transceptor.

### Especificación del nivel 1, condicionada a ese hardware

```
Parámetros (configurados en la puesta en servicio, iguales en ambos extremos):
    DB_Params = BE32(rondas n) || BE32(RTT_base_ns) || BE32(margen_ns) || BE32(t_proc_nominal_ns)

Registros, tras el handshake de enlace:
    R0 || R1 = HKDF-Expand( PRK, "KKUET-DB reg" || TH, 2·n/8 bytes )        # n bits cada uno

Fase rápida, n rondas, sin criptografía en el camino de respuesta:
    verificador: envía un bit de reto c_i aleatorio (del DRBG) y marca t_envío
    probador:    responde de inmediato r_i = bit i de R1 si c_i = 1, de R0 si c_i = 0
    verificador: marca t_llegada
Aceptación: todas las respuestas correctas  Y  |(t_llegada − t_envío) − RTT_base_ns| ≤ margen_ns en TODAS las rondas
Cada extremo actúa una vez como verificador.

Vinculación:
    Link_Session_ID v2 = SHA-256( "KKUET-LSID-v2" || 0x00×3 || TH || DB_Params )[0..15]
    El enlace no anuncia rutas hasta que la fase rápida pasa en ambos sentidos.
```

Sobre la propuesta de ligar el identificador a un margen de tiempo de vuelo: el identificador no puede incluir el tiempo medido, porque cada extremo mide un valor distinto y ambos deben calcular el mismo identificador. Sí puede incluir los parámetros declarados. Así, dos extremos con configuraciones distintas no comparten identificador (G2-09), y un tercero ve qué margen dicen haber comprobado. Sigue siendo una declaración firmada, no una medida verificable por terceros.

### Resistencia por tipo de ataque

| Ataque | Resultado |
| --- | --- |
| Relé que alarga el camino más que el margen | Rechazado (G2-02, 10 ns extra por sentido) |
| Relé que alarga menos que el margen | **Aceptado** (G2-03, 1 ns: 20 cm) |
| Derivación pasiva | **Aceptado** (G2-04) |
| Atacante cercano sin clave | Rechazado (G2-05) |
| Mafia fraud con consulta anticipada | Éxito (3/4)ⁿ: 1,0 × 10⁻⁸ con 64 rondas. Simulado con 8 y 16 rondas: 0,1010 y 0,0106 frente a 0,1001 y 0,0100 teóricos (G2-06) |
| Probador más rápido que el nominal | **Aceptado** más lejos, dentro de la holgura (G2-07) |
| Extremos coludidos | **Aceptado** (G2-08) |

Vector: con el handshake de enlace de la ronda 3, `R0` = `e0b0005811cf6d22`, `R1` = `e8361a7d1a4f58eb`, `DB_Params` = `00000040000003e80000000300000014`, identificador v2 = `09f0de75e9a17600eae5016bd91e7e93`.

Todo este apartado es simulación de la lógica de aceptación con tiempos generados por un modelo. No hay ninguna medida.

## 4.4 Frescura de revisiones: desafío al firmante

El receptor pregunta directamente al firmante del bloque que su vecino le reenvía cuál es su revisión vigente, con un nonce propio. El vecino no puede falsificar la respuesta; solo puede no entregarla, y entonces la ruta se retira. Esto cierra la prueba 14 de la ronda 3 cuando el firmante es honesto, sin depender de ningún reloj.

### Qué puede garantizarse cuando un nodo oculta información

| Situación | Garantía |
| --- | --- |
| M oculta a D una revisión nueva de B, y B es honesto | D lo descubre en el siguiente desafío. M solo puede evitarlo bloqueando el desafío, y pierde la ruta |
| M y B están coludidos | Ninguna. B firma lo que convenga (G3-07) |
| Entre dos desafíos | Ninguna. La ruta puede usar un coste obsoleto hasta `T_RECHECK` (G3-08) |
| D no tiene otro camino hacia B que M | El desafío viaja por M. Sirve igual: M no puede fabricar la firma de B |
| Bloques más arriba en la cadena | Los comprobó cada nodo intermedio al aceptar. Si un intermedio es malicioso, no hay garantía sobre lo que tiene por encima |

No es una garantía de frescura. Es una cota: en el instante en que B firmó la respuesta, esa era su revisión; la obsolescencia máxima es `T_RECHECK` más `T_CHAL`.

### Especificación

Parámetros provisionales: `T_CHAL` = 5 s, `T_RECHECK` = 30 s.

```
Desafío (170 bytes), de D hacia S a través de M:
    "KKUET-REVCHAL-v1" || Target (32) || Época (8) || Secuencia (2) || Signer S (32) || Next M (32) || Challenger D (32) || Nonce (16, del DRBG)

Respuesta (269 bytes), firmada por S:
    cuerpo = "KKUET-REVRESP-v1" || bytes 16..169 del desafío || Status (1) || Block_Rev vigente (2) || SHA-256(SigInput vigente) (32)
    cuerpo || Ed25519( SK_ID de S, cuerpo )
    Status: 0 = arista vigente, 1 = S no tiene esa arista

Al aceptar un anuncio con 2 o más bloques (reglas R1 a R18 de las rondas anteriores):
    la ruta queda provisional; enviar desafío sobre el penúltimo bloque (S → M)
    sin respuesta en T_CHAL                                   → R20, ruta retirada
    firma incorrecta, o campos del desafío no reproducidos    → R21, ruta retirada
    guardar (Block_Rev, resumen) de la respuesta en la tabla de aristas
    Status ≠ 0 o resumen distinto del bloque recibido         → R19, ruta retirada
    en otro caso: ruta confirmada; repetir el desafío cada T_RECHECK mientras se use
S limita las respuestas por desafiante. Si el vecino es el origen, no hay desafío.
```

Cada nodo es desafiado solo por nodos a dos saltos. El coste es una firma por desafío en S y una verificación en D, por ruta en uso y por `T_RECHECK`. No está medido.

### Política temporal

| Caso | Comportamiento |
| --- | --- |
| Reloj desincronizado | Sin efecto. Solo se usan temporizadores locales monotónicos y nonces. No se compara ninguna hora entre nodos |
| Reinicio del receptor | Tabla de aristas vacía. Todo anuncio pasa por desafío antes de confirmarse (G3-09). Las épocas mínimas vienen del estado persistente de 4.2 |
| Reaparición de un vecino | Sesión de enlace nueva. Sus bloques anteriores fallan por R12 (G3-11) y los nuevos se desafían |
| Partición | Si S es inalcanzable, R20 retira la ruta: el camino por S no existe. Al volver, el desafío se confirma (G3-10) |
| Revisión antigua antes de conocer la nueva | El desafío la descubre (G3-02). Después, R16 la rechaza sin más desafíos (G3-03) |

### Mecanismos evaluados y no adoptados como garantía

| Mecanismo | Veredicto |
| --- | --- |
| `Block_Valid_Until` firmado con hora absoluta | No se incorpora. Un receptor con el reloj atrasado aceptaría bloques caducados, y los problemas de reloj F1 y F2 de la auditoría siguen abiertos. Daría como mucho “validez más desfase del receptor” |
| Resumen XOR de revisiones | Rechazado como compromiso de estado. Con 300 bloques propios, el atacante encuentra por álgebra lineal un subconjunto de 138 con el mismo XOR que el conjunto honesto (G3-13, ejecutado) |
| Filtro de Bloom | Rechazado como evidencia. Tiene falsos positivos (1,04 % medido, 1,09 % teórico en el ejemplo) y quien lo emite puede enviarlo saturado y “contener” cualquier revisión (G3-14) |
| Resumen por hash de la tabla de aristas, entre vecinos | Adoptado solo como pista. Si difiere, se piden los anuncios firmados y deciden las firmas (G3-12). No ayuda con el bloque que un firmante dirige al atacante, que no llega por ningún otro vecino |
| Persistir revisiones | No. Viven como mucho lo que una secuencia, 180 s. Se persisten las épocas |

Ninguno de estos mecanismos garantiza consistencia ni disponibilidad si todos los vecinos de un nodo son maliciosos.

### Pruebas ejecutadas

Topología A → B → M → D. B pasa de revisión 0 (`In_Cost` 400) a revisión 1 (`In_Cost` 800).

| Prueba | Ataque | Resultado |
| --- | --- | --- |
| G3-01 | Ninguno; M reenvía la revisión 1 | Aceptado y confirmado |
| G3-02 | M presenta la revisión 0 a un D que nunca vio la 1 | R19, ruta retirada |
| G3-03 | M insiste con la revisión 0 | R16 |
| G3-04 | M no reenvía el desafío | R20 |
| G3-05 | M devuelve una respuesta antigua y legítima de B, de otro nonce | R21 |
| G3-06 | M firma la respuesta con su clave | R21 |
| G3-07 | B y M coludidos | **Confirmada.** Riesgo abierto |
| G3-08 | B cambia de revisión entre dos desafíos | Confirmada, y retirada en el siguiente desafío. **Ventana de 30 s** |
| G3-09 | Receptor reiniciado | R19 |
| G3-10 | Partición y recuperación | R20; después confirmada |
| G3-11 | Vecino que reaparece con bloques de la sesión anterior | R12 |
| G3-12 a G3-14 | Resumen por hash, XOR y Bloom | Ver tabla anterior |

## 4.5 Muestreo con revelación diferida y contabilidad de tráfico

Las sondas dedicadas de la ronda 3 se sustituyen por un muestreo del tráfico real: el emisor elige en secreto qué tramas auditar y lo revela después de enviarlas. El receptor no puede favorecer las tramas auditadas porque no sabe cuáles son. La contabilidad de bytes entre vecinos se añade como libro firmado: localiza un enlace con descuadre, nunca un culpable.

### Evaluación de la propuesta de integrar sondas en el tráfico real

La idea es correcta, pero no en su forma directa. En un enlace, el receptor tiene la clave: cualquier marca dentro de la trama, cifrada o no, la ve en cuanto descifra. Lo que funciona es que no exista marca: todas las tramas son candidatas y la selección se revela después. El coste es que el receptor debe calcular y guardar un token de todas las tramas.

### Modelo de conocimiento

| Actor | Qué sabe |
| --- | --- |
| Emisor | Sus tramas, la semilla de muestreo antes de la ventana, los tokens de las tramas muestreadas |
| Receptor | Las tramas que llegan íntegras y sus tokens. La semilla, solo cuando se revela |
| Atacante en el medio, sin claves | Nada: todo viaja dentro del cifrado del enlace |
| Receptor ante una trama dañada | Los bits no dañados. No el token, salvo que corrija los errores por fuerza bruta (límite ya descrito en la ronda 3) |

### Especificación

```
Claves por dirección, derivadas del PRK del handshake de enlace (HKDF-Expand, 32 bytes):
    k_tok = HMAC-SHA256( PRK, "KKUET-LINK tok i2r" || 0x01 )        # r2i para el otro sentido
    k_ack = HMAC-SHA256( PRK, "KKUET-LINK ack i2r" || 0x01 )

Token de una trama (16 bytes) = HMAC-SHA256( k_tok, BE64(Packet_Counter) || trama cifrada completa )[0..15]

Ventana w = 1024 tramas consecutivas por contador. Antes de la ventana el emisor toma Seed (32 bytes) del DRBG.
Trama muestreada  ⇔  primer byte de HMAC-SHA256( Seed, BE64(Packet_Counter) ) < 16          # 1 de cada 16

Receptor: guarda en un anillo el token de TODA trama íntegra (65536 entradas × 16 B = 1 MiB por dirección).
Emisor, terminada la ventana: envía K-SAMPLE-REVEAL( w, Seed ).
Receptor: calcula la lista de muestreadas y responde
    Bitmap (1 bit por muestreada, en orden de contador) ||
    Tag (16) = HMAC-SHA256( k_ack, "KKUET-SACK-v1" || 0x00×3 || Link_Session_ID || BE32(w) || Seed || Bitmap || tokens de las marcadas )[0..15]
Emisor: recalcula el Tag con sus propios tokens.
    incorrecto → ventana entera contada como perdida, alarma;  correcto → pérdida = bits a 0 / muestreadas
El acuse se repite en 3 mensajes; se acepta el primero. Cada extremo audita su propia dirección de envío.
```

**Dependencia de hardware:** un MAC adicional por trama a velocidad de línea y el anillo de tokens. HMAC-SHA256 es la referencia; una implementación real usará una primitiva más barata, que habrá que especificar y analizar. No he medido ningún coste.

| Cuestión | Respuesta |
| --- | --- |
| Tokens y tag de 128 bits | Adoptados. El token no viaja; el tag cuesta 16 bytes por ventana |
| Autenticación del acuse | Tag con clave propia, dentro del cifrado del enlace |
| Separación de dominios | Claves distintas para token y acuse, y por dirección; etiqueta propia en el tag |
| Replay entre ventanas y sesiones | El tag liga ventana, semilla y sesión de enlace (G5-04, G5-05) |
| Retransmisiones y duplicados | En el enlace no hay retransmisión: cada trama tiene un contador único. Un duplicado exacto lo descarta la ventana anti-replay; el token liga el contador (G5-09) |
| Ida y vuelta | Cada sentido lo mide su emisor. La pérdida del acuse se mitiga con la triple copia |
| Ancho de banda | Unos 62 bytes de acuse más 36 de revelación por cada 1024 tramas |

### Contabilidad de tráfico

```
Libro (196 bytes), cada 10 s por enlace, firmado por quien informa:
    "KKUET-LEDGER-v1" || 0x00 || Reporter (32) || Peer (32) || Link_Session_ID (16) || Interval (4)
    || tramas_tx (8) || bytes_tx (8) || tramas_rx_íntegras (8) || bytes_rx (8) || Ed25519
```

| Qué | Naturaleza |
| --- | --- |
| Tramas y bytes que yo envío por un enlace | Medición directa |
| Entrega al receptor del enlace, por muestreo | Medición directa, estadística |
| Tramas que mi vecino dice haber recibido | Declaración firmada. Autenticada, no verificada |
| Descuadre entre lo que un extremo dice enviar y el otro dice recibir | Localiza el enlace. No dice cuál de los dos miente ni si es pérdida física (G5-12) |
| Lo que un nodo recibe frente a lo que reenvía, entrega y declara descartar | Inferencia, si un tercero reúne los libros de todos sus enlaces (G5-14). Ese mecanismo de recogida no está definido |
| Descarte malicioso declarado como congestión | No demostrable (G5-13) |
| Que una pérdida extremo a extremo la causó el vecino inmediato | No demostrable. No se atribuye |

Penalización: un nodo solo encarece su propio enlace, y solo con su propia medida por muestreo. Un descuadre de libros o una pérdida extremo a extremo generan alarma, no coste.

### Pruebas ejecutadas

| Prueba | Situación | Resultado |
| --- | --- | --- |
| G5-01, G5-02 | Receptor honesto, sin pérdidas y con 2 % | Acuse válido; 0 de 74 y 2 de 64 muestreadas perdidas |
| G5-03 | Declara recibidas tramas muestreadas que perdió | Acuse inválido |
| G5-04, G5-05 | Replay en otra ventana; en otra sesión | Acuse inválido |
| G5-06 | Bitmap alterado conservando el tag | Acuse inválido |
| G5-07 | Receptor que descarta el 10 % sin conocer la muestra, 40 ventanas | Pérdida estimada 10,4 %, real 10,0 % |
| G5-08 | La semilla se filtra antes de tiempo y el receptor protege solo las muestreadas | **Pérdida estimada 0 %, real 9,4 %** |
| G5-10 a G5-14 | Libros coherentes, receptor que declara de más, descuadre, congestión declarada, descarte no declarado | Ver tabla anterior |

## 4.6 Identificadores de sesión de 64 bits

`Receiver_Session_ID` pasa a 64 bits: 16 bits del contador de arranque seguidos de 48 bits aleatorios, siempre comprobados contra la tabla de activos y en cuarentena. La cabecera del datagrama E2E pasa de 12 a 16 bytes, y esos 16 bytes son el AAD.

Rectifico en parte lo que sostuve en la ronda 3. Sigue siendo cierto que la seguridad no depende de la anchura: un identificador equivocado o adivinado solo provoca una verificación de tag que falla. Pero el argumento de la ronda 3 descansaba en que la tabla se consulta bien y en una simulación, y 32 bits no daban margen si esa comprobación fallaba o tras un reinicio. Con el prefijo de arranque, la no reutilización entre arranques se cumple por construcción y no por probabilidad.

### Especificación

```
Receiver_Session_ID (8) = BE16( Boot_Counter mod 65536 ) || 6 bytes del DRBG
Cabecera E2E (16)       = Receiver_Session_ID (8) || Counter (8, big-endian)
AEAD: nonce = 00000000 || LE64(Counter);  AAD = cabecera de 16 bytes

asignar(ahora):
    eliminar de la cuarentena las entradas con más de 120 s
    hasta 8 intentos:
        v = prefijo || 6 bytes del DRBG
        si los 6 bytes no son todos cero, y v no está activo ni en cuarentena: marcar activo; devolver v
    error ID_ALLOC_FAIL                       # generador defectuoso: fallar cerrado, no entregar un duplicado
cerrar(v, ahora): quitar de activos; poner en cuarentena con la hora
```

| Cuestión | Respuesta |
| --- | --- |
| Colisión entre sesiones activas | Imposible por construcción: la tabla se consulta antes de entregar. No depende de la anchura |
| Sesiones paralelas con el mismo par | Identificadores distintos; es la misma tabla |
| Cuarentena | 120 s (provisional). Es higiene de diagnóstico: un datagrama tardío hacia un identificador reasignado falla el tag de todos modos (G6-07) |
| Reutilización tras expirar | Permitida (G6-06) |
| Reinicio | Prefijo distinto: ningún identificador del arranque anterior puede repetirse (G6-05), aunque la tabla se haya perdido |
| Límite | El prefijo se repite cada 65 536 arranques (G6-08) |
| Sin comprobar la tabla, 48 bits aleatorios | Colisión con 100 000 sesiones: 1,8 × 10⁻⁵; con un millón: 0,18 %. Por eso la comprobación es obligatoria |
| Coste | 4 bytes más por datagrama |

### Pruebas ejecutadas

Vector: identificador `00291882e579f61f`; datagrama con contador 0 y datos `KKUET datagram 0`:

```
00291882e579f61f0000000000000000ec5de2edfb40ae9cd04ad6e7c7258d6264dc14aa88c662dc42e61764a61c7524
```

| Prueba | Situación | Resultado |
| --- | --- | --- |
| G6-01, G6-02 | Datagrama íntegro; un bit del identificador cambiado | Aceptado; rechazado por tag |
| G6-03 | Generador que devuelve siempre el mismo valor | Segunda asignación: ID\_ALLOC\_FAIL |
| G6-04 | Generador con ciclo de 3 valores | 3 distintos; la cuarta falla cerrada |
| G6-05 | Mismo flujo aleatorio en los arranques 41 y 42, 1000 asignaciones cada uno | 0 identificadores comunes |
| G6-06 | Identificador cerrado en t = 10 y propuesto de nuevo | Evitado en t = 20; reutilizado en t = 130 |
| G6-07 | Datagrama antiguo hacia un identificador reasignado | Rechazado por tag |
| G6-08 | Arranques 41 y 65 577 | Mismo prefijo: límite declarado |

Las pruebas G6-03 a G6-05 usan generadores adversarios para ejercitar la propiedad, en lugar de contar asignaciones aleatorias sin duplicados.

## 5 y 6. Código y resultados

El código completo es `kkuet_vectors_r4.py` y el resultado completo es `kkuet_vectors_r4.json`; ambos se entregan como ficheros junto a este documento y no se copian aquí.

- Reproducción: `python3 kkuet_vectors_r4.py > kkuet_vectors_r4.json`, con `kkuet_vectors_r3.py` en el mismo directorio. El script importa de la ronda 3 la cadena de rutas v3 y el handshake de enlace.
- Entorno de la ejecución entregada: Python 3.13.18, `cryptography` 50.0.1 sobre OpenSSL 4.0.2, Linux x86\_64.
- El JSON contiene 80 pruebas. Cada una lleva objetivo, estado inicial, mensaje o ataque, resultado esperado, resultado obtenido, qué demuestra y qué no demuestra.
- Todas las semillas son explícitas y están en el código. Las claves, semillas y “fuentes de entropía” son vectores públicos de prueba y no deben usarse en producción.
- Las firmas se verifican con la función de OpenSSL porque todas las claves de prueba son honestas. El verificador estricto de Ed25519 está en `kkuet_vectors_r2.py`.

## 7. Análisis de las pruebas

Las 80 pruebas dan el resultado que la especificación predice. Eso incluye 14 pruebas en las que la especificación predice que el ataque funciona: “coincide” no significa “seguro”.

| Grupo | Pruebas | Qué demuestran | Qué no demuestran |
| --- | --- | --- | --- |
| G1 Entropía | 14 | Que la lógica entra en OK, DEGRADED o FAIL ante cada fuente simulada, y que sin entropía no se emite ninguna clave | La calidad de ninguna fuente real. La corrección de HMAC\_DRBG frente a CAVP |
| G4 Estado | 17 | Que la carga detecta el rollback cuando hay un ancla posterior o un testigo honesto con evidencia, y que no lo detecta en los cuatro casos señalados | Nada sobre un TPM, una flash o la persistencia real de un testigo |
| G2 Distancia | 9 | Que el criterio de aceptación responde como se describe a tiempos de un modelo, y que la tasa de éxito del fraude simulado coincide con (3/4)ⁿ | Ninguna propiedad física. Dos de las nueve son consecuencias lógicas, no ejecuciones |
| G3 Frescura | 14 | Que el desafío descubre una revisión oculta con firmante honesto, y que XOR y Bloom son manipulables | Comportamiento en una red: sin convergencia, sin pérdidas, sin temporizadores reales |
| G5 Sondas y libros | 14 | Que el acuse rechaza bitmap, ventana y sesión manipulados, y que el receptor no puede favorecer lo que no sabe que se audita | El coste en hardware. Pérdidas en ráfaga. La resistencia a corrección por fuerza bruta |
| G6 Identificadores | 8 | Que el asignador nunca entrega un duplicado activo, ni ante generadores adversarios | La tabla en hardware o con concurrencia |
| G8 Revisión | 4 | Longitudes, unicidad de etiquetas, y que alterar `Block_Count` o `Flags` no da un anuncio aceptable | No sustituye a una revisión por terceros |

### Predicciones mías que fallaron en la primera ejecución

Tres expectativas estaban mal y las corregí tras ver el resultado. Las dejo anotadas porque una prueba cuyo valor esperado se ajusta después vale menos:

- G1-04: preví que la fuente de 2 bits por byte caería por la prueba de proporción; cayó antes por la de repetición. Añadí G1-04b para ejercitar la de proporción.
- G4-11: preví CONFIRMADO con tres testigos y uno falsificador. Salió PROVISIONAL, y es lo correcto: con n = 3 y f = 1 el quórum es 3. De ahí sale el requisito de cuatro testigos y la prueba G4-11b.
- G3-01, G3-02 y G3-09: calculé mal la métrica esperada (olvidé el último salto). El veredicto de seguridad no cambiaba.

### Diferencias entre la especificación y el código de referencia

El criterio de aceptación exige correspondencia. Estos puntos están en la especificación y no en el código:

- La resiembra por tiempo (60 s). El código solo resiembra por número de llamadas.
- El guardado de huellas de semilla dentro del fichero de estado. La prueba G1-06 las pasa en memoria; el formato `KKS2` no tiene todavía ese campo.
- La espera de 120 s tras FRÍO o ROLLBACK DETECTADO.
- El temporizador `T_ANCHOR`. En las pruebas el ancla se incrementa a mano.
- Los temporizadores `T_CHAL` y `T_RECHECK` y el límite de respuestas por desafiante. La ausencia de respuesta se simula devolviendo “nada”.
- La triple copia del acuse de muestreo (se simuló en la ronda 3, no aquí).
- Toda la fase rápida de distancia a nivel físico.
- La recogida de libros por un tercero.

Hasta que estos puntos tengan código y prueba, sus propiedades son de diseño, no demostradas.

## 8. Riesgos que siguen abiertos

Ninguno de estos riesgos tiene solución dentro del protocolo tal como está; varios no la tienen con criptografía.

| Riesgo | Prueba que lo muestra | Por qué sigue abierto |
| --- | --- | --- |
| Fuente de entropía determinista que pasa las pruebas de salud | G1-09 | Indetectable desde dentro. Dos fuentes independientes lo mitigan solo si una es honesta |
| Rollback con el nodo aislado, dentro de la misma ancla TPM | G4-04, G4-06 | Cerrarlo exige una escritura TPM por cambio de estado |
| Testigos que pierden su evidencia, o más de f maliciosos | G4-08, G4-10 | Límite de cualquier esquema de testigos |
| Switch con menos de cuatro vecinos | G4-11 | No alcanza tolerancia a un testigo defectuoso |
| Relé más corto que el margen y derivación pasiva | G2-03, G2-04 | Límite físico de la medida de tiempo de vuelo |
| Holgura por tiempo de proceso | G2-07 | No verificable desde fuera |
| Dos nodos certificados coludidos: enlace falso, distancia falsa, revisión falsa | G2-08, G3-07 | No hay verificador honesto en ese enlace. Solo lo limita una lista de adyacencias firmada por la CA, pendiente de decisión desde la ronda 2 |
| Coste obsoleto entre dos desafíos | G3-08 | Ventana de `T_RECHECK`. Acortarla sube la carga de firmas |
| Semilla de muestreo revelada antes de tiempo | G5-08 | Depende de la disciplina del emisor |
| Corrección por fuerza bruta de tramas con pocos bits erróneos | Ronda 3 | El receptor tiene la clave y un oráculo de integridad |
| Descarte malicioso declarado como congestión | G5-13 | Indistinguible en la contabilidad |
| Prefijo de arranque repetido cada 65 536 arranques | G6-08 | Límite del formato |

Riesgos estructurales que estas rondas no han tocado:

- El cifrado por salto del enlace (construcción del nonce con `Link_Epoch` y `Packet_Counter`, AAD, renovación) sigue sin especificación binaria. Los tokens de 4.5 dependen de él.
- El formato, la validación y la distribución de certificados siguen sin definir. De ellos depende la vinculación de identidad en Noise IK y la regla R8.
- Los problemas de reloj y de revocación de la auditoría inicial (F1, F2, F4) siguen abiertos.
- El handshake de enlace es una propuesta mía sin análisis formal, y no es el de KKUET 3.3.3.
- No existe ninguna segunda implementación. Todo lo dicho sobre interoperabilidad es hipótesis.
- El coste total en firmas, verificaciones y bytes por ruta no está medido en ninguna ronda.

## 9. Requisitos para un prototipo de dos nodos

Un prototipo de dos nodos puede validar el enlace, el generador aleatorio, el estado local y las medidas físicas. No puede validar testigos, cadenas de más de un salto ni el desafío de revisiones.

### Hardware

- [ ] Dos placas con FPGA y jaulas ópticas, con acceso a los contadores FEC por fibra y a marcas de tiempo en la MAC.
- [ ] Un TPM 2.0 por placa. Comprobar en su hoja de datos: contadores NV monotónicos, resistencia de escritura, sellado, y si implementa Ed25519 (probablemente no).
- [ ] Dos fuentes de entropía independientes por placa, con acceso a las muestras brutas.
- [ ] Bobinas de fibra de longitud conocida (por ejemplo 10 m, 100 m y 1 km) y un divisor óptico pasivo.

### Software

- [ ] Segunda implementación, en otro lenguaje y con otra biblioteca criptográfica, hecha por otra persona a partir de los documentos y no del código Python. Debe reproducir los vectores de las cuatro rondas.
- [ ] HMAC\_DRBG validado con vectores CAVP.
- [ ] Ed25519, X25519 y ChaCha20-Poly1305 pasados por Wycheproof, con el verificador estricto de la ronda 2.
- [ ] Especificación binaria del cifrado por salto, que hoy falta.

### Medidas que el prototipo debe producir

1. Entropía mínima estimada de cada fuente según SP 800-90B, para fijar los cortes de las pruebas de salud.
2. Resolución y variación de las marcas de tiempo, y tiempo de respuesta mínimo y máximo de una trama. De ahí sale la holgura real de distancia.
3. Tiempo de ida y vuelta con cada bobina, y si la alarma de línea base salta al añadir 10 m, 100 m y un divisor pasivo. La predicción es que el divisor no se detecta.
4. Caudal máximo con un MAC adicional por trama y anillo de tokens.
5. Arranque en frío, corte de alimentación durante la escritura del estado, y restauración manual de un fichero antiguo, contra el TPM real.
6. Fallo provocado de cada fuente de entropía con sesiones activas.
7. Tasa de reordenamiento entre fibras, para dimensionar la ventana anti-replay.

### Qué exige más nodos

| Función | Nodos mínimos |
| --- | --- |
| Cadena de rutas con un nodo intermedio; desafío de revisiones | 3 en línea |
| Variantes por distintos vecinos; resumen de aristas | 4 |
| Testigos con f = 1 y tolerancia a uno caído | 5 (un nodo y cuatro vecinos) |
| Partición y recuperación | 4 o más |
