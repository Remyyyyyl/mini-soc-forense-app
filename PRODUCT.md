# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

delegated: FastAPI + Jinja2 + HTMX con CSS propio y SQLite como índice derivado; CLI comparte la misma capa de servicio. La IA local usa un proveedor OpenAI-compatible configurable (Ollama por defecto).

## Users

Analistas forenses o de seguridad que trabajan localmente con logs Linux (auth, sudo, audit, syslog y journald) y necesitan reconstruir qué pasó, preservar evidencia y redactar hallazgos defendibles. Un operador local administra usuarios y casos; analistas y lectores acceden desde la web.

## Product Purpose

Convertir evidencia de logs en un expediente verificable: preservar los archivos con integridad comprobable, normalizarlos por línea con trazabilidad hasta el byte original, señalar indicios de exfiltración mediante reglas deterministas versionadas y permitir revisión humana, notas y exportación de informes. El éxito es que cualquier hallazgo pueda rastrearse a una línea concreta y que la verificación detecte manipulación.

## Positioning

El núcleo determinista produce eventos, reglas y hallazgos reproducibles; la IA local solo redacta y responde como copiloto con citas validadas contra el expediente, sin autoridad sobre los hallazgos. Los datos de custodia son blobs content-addressed y un ledger append-only encadenado por hash; la base de datos es un índice que se puede reconstruir.

## Operating Context

Uso local monousuario o de equipo pequeño en una máquina Linux. Flujo: crear caso, ingerir logs (CLI o web), normalizar y analizar, revisar hallazgos, verificar integridad, consultar al copiloto IA opcional, exportar informe y registrar notas. Interfaz en español.

## Capabilities and Constraints

- Fuentes soportadas: auth.log, sudo.log, audit.log, journald (JSON) y syslog.
- Evidencia inmutable por sha256; ledger con hash encadenado; `verify` recalcula todo.
- SQLite + FTS5 es índice derivado y reconstruible (`reindex`).
- Reglas YAML versionadas y deterministas; IDs de hallazgo estables.
- Triage humano y notas append-only en el ledger.
- Autenticación local con usuarios creados por CLI (`admin`, `analyst`, `viewer`), sesión por cookie HttpOnly; sin registro público ni credenciales por defecto.
- IA local opcional y apagable; registra procedencia en `ai_runs`; nunca escribe hallazgos ni ledger de custodia.
- Sin CDNs externos en la interfaz; assets locales.
- El proyecto no debe mencionar contextos académicos ni personales.

## Brand Commitments

Interfaz en español, sobria y precisa, orientada a la tarea; sin estética de terminal como disfraz. Sin emojis en el producto.

## Evidence on Hand

Fixtures sintéticos de logs para demostración y pruebas; no hay datos reales ni clientes.

## Product Principles

1. Los datos de custodia están en disco; la base de datos es un índice reconstruible.
2. Determinismo antes que IA: parsers y reglas explícitos, versionados y probados.
3. Todo hallazgo cita su fuente exacta (evidencia, línea, offset, hash).
4. La IA redacta borradores con citas verificadas, nunca dicta veredictos.
5. Lo que no está demostrado o verificado no se afirma.
