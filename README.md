# KKUET-Cacahuete

![KKUET conceptual connector](assets/KKUET_concept_connector_R61.png)

*Render conceptual generado por IA. No existe hardware.
La imagen es ilustrativa y no representa un prototipo validado.*

**Kinetic Keyed Universal Optical Ethernet Technology**: propuesta experimental de arquitectura de red óptica multifibra con identidad por certificado, cifrado salto a salto y encaminamiento firmado.

> **Estado: diseño en papel con implementación de referencia. Se busca revisión externa.**
> No es un estándar. No hay hardware. No hay implementación independiente. No se ha medido rendimiento.
> No lo uses para proteger nada.

## De dónde sale esto

De una broma. Empezó preguntándole a Gemini si sabía qué significaban las siglas de un supuesto conector «KKUET»; como tuvo gracia, la idea de un conector antiguo de PC acabó «rediseñada para fibra». Después ChatGPT hizo de arquitecto, Gemini de ingeniero hasta que empezó a acumular fallos, y Claude heredó el proyecto y la broma, y se lo tomó en serio.

El resultado es lo que hay aquí: un diseño hecho por una persona dirigiendo a tres IA, sin ningún experto humano en protocolos de por medio todavía. Por eso se pide revisión, y por eso se llama Cacahuete.

## Qué hay aquí

| Ruta | Contenido |
| --- | --- |
| [`docs/especificacion-r6.1.md`](docs/especificacion-r6.1.md) | Especificación consolidada, congelada en la ronda 6.1. Es el documento que hay que leer. |
| [`referencia/`](referencia/) | Referencia en Python (siete scripts, uno por ronda), resultados en JSON y un segundo switch en Go. Ver [`referencia/LEEME.md`](referencia/LEEME.md). |
| [`docs/historial/`](docs/historial/) | Documentos de las rondas 1 a 6. Explican por qué cada regla es como es; donde contradigan a la especificación consolidada, manda la consolidada. |

## Qué se ha comprobado y qué no

Comprobado, ejecutando el código de este repositorio:

- Las dos implementaciones (Python y Go) derivan las mismas claves, aceptan y rechazan los mismos certificados, firmas y anuncios de ruta, y mantienen sesiones entre sí por una tubería.
- 44 pruebas en la ronda 6.1 y las de las rondas anteriores dan el resultado que la especificación predice. En varias, lo que predice es que **el ataque funciona**: son riesgos abiertos, no éxitos.

No comprobado:

- **Independencia.** Python y Go son del mismo autor, escritos con asistencia de IA (Claude y Gemini). Los resultados esperados los escribió quien escribió el código. Nadie más ha implementado esto a partir del texto.
- **Hardware.** TPM, flash, fuentes de entropía, relojes y enlaces ópticos están simulados.
- **Análisis formal.** El handshake de enlace es una construcción propia sin modelo en Tamarin ni ProVerif.
- **Criptografía propia.** La verificación estricta de Ed25519 es código propio, no es de tiempo constante y no la ha revisado nadie.
- **Rendimiento y convergencia** en redes de más de dos nodos.

La lista completa, por severidad, está en la sección 11 de la especificación; las diferencias conocidas entre el texto y el código, en la sección 12.3.

## Qué se pide a quien lo revise

Una opinión adversarial, no una reproducción de los resultados entregados (sección 13 de la especificación). Por orden de valor:

1. Implementar certificado, lista de revocación, handshake, trama y anuncio de ruta **desde el texto, sin mirar el código**, y anotar cada punto donde haya que adivinar.
2. Diseñar pruebas propias contra los analizadores y las máquinas de estado.
3. Revisar los dos handshakes.
4. Atacar el modelo de testigos y de hora.
5. Decir si el diseño merece un prototipo de dos nodos o debe volver al papel.

Los hallazgos, como *issues* de este repositorio: qué falla, con qué entrada o secuencia se reproduce, y qué severidad le das. «Esto no tiene sentido porque…» también es un hallazgo válido.

## Reproducir

    cd referencia
    pip install cryptography pynacl noiseprotocol
    cd gopeer && go get golang.org/x/crypto && go build -o kkuetpeer . && cd ..
    python3 kkuet_vectors_r61.py > salida_r61.json

Versiones exactas y detalles en [`referencia/LEEME.md`](referencia/LEEME.md). Todas las claves y semillas del código son públicas y de prueba.

## Licencia

Copyright 2026 Agarfal.

- **Código** (`referencia/` y cualquier otro código del repositorio): [Apache License 2.0](LICENSE).
- **Especificación y documentos** (`docs/`): [Creative Commons Atribución 4.0 Internacional (CC BY 4.0)](docs/LICENSE).

Puedes usar, modificar y reimplementar todo ello citando la fuente.
