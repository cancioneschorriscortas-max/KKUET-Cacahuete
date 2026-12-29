# KKUET - paquete de auditoria R6.1

KKUET es una propuesta experimental. No es un estandar. No hay implementacion independiente:
la referencia Python y el segundo switch en Go son del mismo autor. Todo lo que depende de hardware
(TPM, flash, entropia, relojes, enlaces) esta SIMULADO. Las claves y semillas son publicas y de prueba.

La especificacion vigente es el documento "KKUET - Especificacion consolidada R6.1". Los JSON contienen
resultados esperados escritos por el autor del codigo: no son una verdad de referencia.

## Contenido

| Fichero | Ronda | Contenido vigente |
| --- | --- | --- |
| kkuet_vectors.py / .json | 1 | Noise IK y Split(); funcion de coste |
| kkuet_vectors_r2.py / .json | 2 | Ed25519 estricta (18 vectores); ventana anti-replay |
| kkuet_vectors_r3.py / .json | 3 | Reglas de frescura R13-R18 sobre la cadena v3 |
| kkuet_vectors_r4.py / .json | 4 | HMAC_DRBG; identificadores E2E; desafio al firmante |
| kkuet_vectors_r5.py / .json | 5 | Anclas; checkpoint y recibo; KKUET_CERT; trama por salto |
| kkuet_vectors_r6.py / .json | 6 | KKUET_SRL; registros y mensajes de control; handshake completo |
| kkuet_vectors_r61.py / .json | 6.1 | Reloj de dos cotas; KKS3; ruta v4; paridad con Go |
| gopeer/main.go, strict.go | 6.1 | Segundo switch en Go |

Cada script importa (y reejecuta) los anteriores. El grupo X de kkuet_vectors_r6.py se ejecuto contra el
binario Go de la ronda 6; el Go actual cambio de protocolo y ese guion ya no es ejecutable contra el.

## Versiones de la ejecucion entregada

- Linux x86_64
- Python 3.13.18; cryptography 50.0.1 (OpenSSL 4.0.2)
- PyNaCl 1.6.2 y noiseprotocol 0.3.1: solo para los contrastes de las rondas 1 y 2
- Go 1.27.5; golang.org/x/crypto commit 9fdfd38; golang.org/x/sys commit cbc2f61

## Reproducir

    pip install cryptography pynacl noiseprotocol
    cd gopeer && go get golang.org/x/crypto && go build -o kkuetpeer . && cd ..
    python3 kkuet_vectors_r61.py > salida_r61.json     # de medio minuto a dos minutos

Comprobado antes de entregar: descomprimido en un directorio limpio, el paquete compila y produce un JSON
identico a kkuet_vectors_r61.json (44 pruebas). La compilacion se hizo contra copias locales de los dos
commits indicados; la orden `go get` NO pudo probarse en el entorno de trabajo (sin acceso al proxy de Go).

Sin el binario gopeer/kkuetpeer, el grupo G queda marcado como no ejecutado.
La variable KKUET_GO_PEER permite indicar otra ruta al binario.

## Que significa "coincide" en los JSON

Que el resultado obtenido es el que la especificacion predice. En varias pruebas lo que predice es que
el ataque FUNCIONA: son los riesgos abiertos. Cada JSON lleva ademas el historial de pruebas que fallaron
en su primera ejecucion y por que.
