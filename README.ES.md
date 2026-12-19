> Idiomas disponibles / Available languages: [Español](README.ES.md) / [English](README.md)

# Auditoría de exposición digital

Laboratorio reproducible y no intrusivo para evaluar la configuración expuesta públicamente de **un hostname autorizado**. Vincula ciberseguridad aplicada, riesgo tecnológico y evidencia técnica verificable sin intentar explotación.

El propósito es documentar qué expone un punto de acceso público en un momento determinado, diferenciar los controles observados de los elementos que requieren revisión y conservar un registro de evidencias que pueda examinarse posteriormente.

## Alcance

| Área | Evidencia recogida |
|---|---|
| DNS | Direcciones IPv4/IPv6 públicas devueltas por el resolvedor del sistema y la única dirección muestreada |
| HTTP | Estado de respuesta de la raíz y si una redirección estándar conduce a HTTPS |
| TLS | Verificación del certificado y hostname muestreados, protocolo y cifrado negociados, vencimiento |
| Cabeceras HTTPS | Observaciones sobre HSTS, CSP, protección contra MIME sniffing, controles de enmarcado, Referrer-Policy y Permissions-Policy |
| Evidencia | Fecha y hora UTC, JSON estructurado, Markdown y manifiesto de integridad SHA-256 |

El programa utiliza solo la biblioteca estándar de Python durante la ejecución. No rastrea contenidos, sigue redirecciones, enumera subdominios, escanea puertos adicionales, prueba credenciales ni recopila cuerpos de respuesta.

## Ejecución local

Requiere **Python 3.10+**.

```bash
git clone https://github.com/metorresponce/digital-exposure-audit.git
cd digital-exposure-audit
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell (en su lugar):
# .\.venv\Scripts\Activate.ps1
python -m pip install .
digital-exposure-audit --help
```

Ejecutá la auditoría únicamente contra un nombre de host que controles o tengas autorización para evaluar. Sustituí el ejemplo por el dominio autorizado:

```bash
digital-exposure-audit HOSTNAME_AUTORIZADO --authorized --output-dir audit-output
```

Indicá solo el hostname, sin protocolo, ruta, puerto ni credenciales. El programa resuelve primero el dominio, bloquea las direcciones no públicas y contacta una única dirección pública resuelta mediante los puertos TCP 80 y 443. Se mantiene la verificación normal del certificado y SNI. La opción `--timeout` limita cada operación de socket (1–15 segundos); la resolución DNS depende del sistema operativo.

También puede ejecutarse desde el código fuente sin instalar el paquete:

```bash
# Linux / macOS
PYTHONPATH=src python -m digital_exposure_audit --help
# Windows PowerShell
$env:PYTHONPATH = "src"
python -m digital_exposure_audit --help
```

## Registro de evidencias

Cada ejecución crea un directorio con nombre único:

- `audit.json` — observaciones estructuradas y hallazgos contextualizados.
- `audit.md` — informe legible.
- `SHA256SUMS` — huellas SHA-256 de los dos informes.

En sistemas con la utilidad GNU, ejecutá `sha256sum -c SHA256SUMS` desde el directorio generado. En PowerShell, compará los valores obtenidos mediante `Get-FileHash audit.json, audit.md -Algorithm SHA256` con el manifiesto.

Consultá el [informe sintético de ejemplo](examples/audit.example.md) y su [versión JSON](examples/audit.example.json). Son datos ilustrativos, no una auditoría en vivo ni resultados de un sitio real.

Estados:

- **observed** — se observó el comportamiento o control indicado.
- **review** — la configuración observada merece una revisión contextual.
- **unavailable** — no fue posible obtener una observación.
- **not_assessed** — falta un requisito previo o la comprobación no corresponde al contexto.

## Reproducibilidad y pruebas

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

En PowerShell, configurá antes `$env:PYTHONPATH = "src"`.

El [workflow de GitHub Actions](.github/workflows/ci.yml) ejecuta pruebas unitarias sin conexión a objetivos externos en Python 3.10–3.13. Comprueban la validación de entradas, las restricciones de direcciones, la minimización de datos de redirección, el comportamiento de verificación TLS, el límite de solicitudes y la integridad de la evidencia.

## Interpretación y límites

- DNS representa una instantánea del resolvedor, no un inventario autoritativo. Solo se muestrea una dirección pública; la configuración puede variar entre nodos CDN.
- Se registran las redirecciones sin seguirlas. Las cabeceras solo se evalúan ante una respuesta HTTPS satisfactoria de la raíz.
- La presencia de una cabecera no demuestra la solidez de una política. Su ausencia invita a revisar el contexto: no confirma una vulnerabilidad ni una prioridad de riesgo.
- La verificación TLS se limita a la conexión muestreada; no enumera protocolos ni cifrados.
- Los hashes permiten detectar cambios de los archivos respecto del manifiesto. No son firmas digitales, prueba de autoría, sellos de tiempo confiables ni una cadena de custodia completa.
- No se afirma cumplimiento regulatorio, cobertura de una prueba de penetración ni certificación de seguridad.

## Autor

**Mariano Enrique Torres Ponce** — Riesgo Tecnológico y Ciberseguridad Aplicada  
[Perfil profesional](https://www.metorresponce.com/) · [Riesgo Tecnológico](https://www.riesgotecnologico.com/) · [Archivo de investigación académica](https://github.com/metorresponce/academic-impact)

El repositorio es una demostración técnica independiente de los entornos productivos.
