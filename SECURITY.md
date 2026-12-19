# Security and responsible use

Use this project only on publicly reachable hostnames that you own or are explicitly authorized to assess. The CLI requires an authorization acknowledgment; it cannot verify your entitlement to test a host.

This laboratory performs bounded DNS and root HTTP/HTTPS checks. It is not a vulnerability scanner or a penetration-testing framework. It refuses resolved non-public IP addresses, connects to a previously validated address, keeps certificate verification enabled, and never follows redirects. The reports can nevertheless contain infrastructure metadata. Keep reports private unless the system owner approves their publication.

If you discover a flaw in this repository, report it privately to the maintainer using the contact route on the [professional website](https://www.metorresponce.com/). Avoid including live credentials, cookies, or confidential audit results.

## Español

Utilizar únicamente sobre nombres de host públicos propios o debidamente autorizados. La confirmación requerida por la CLI no verifica la titularidad ni el alcance de una autorización. El laboratorio realiza comprobaciones acotadas, no explotación de vulnerabilidades. Los informes pueden contener metadatos de infraestructura: conservarlos en privado salvo autorización del titular. Comunicar errores del repositorio de manera privada mediante el [sitio profesional](https://www.metorresponce.com/), sin credenciales ni información confidencial.
