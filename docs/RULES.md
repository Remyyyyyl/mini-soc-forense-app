# Reglas deterministas

Las reglas viven en [`src/minisoc/rules/pack.yaml`](../src/minisoc/rules/pack.yaml) y se cargan en cada sincronización del índice. Se puede usar otro archivo con `MINISOC_RULES_FILE` o `--data-dir` + variable de entorno. El hash del paquete queda asociado al caso en el índice y se muestra como versión de reglas.

## Formato

Cada regla tiene:

```yaml
- id: mi-regla              # slug único [a-z0-9-]
  version: 1                # súbela si cambias la lógica
  type: event | threshold | sequence
  severity: low | medium | high | critical
  title: Texto corto
  description: Qué detecta
  explanation: Interpretación para el analista (se muestra en el detalle y el informe)
```

### `event`

Se evalúa sobre cada evento parseado:

```yaml
  match: <condición>
```

### `threshold`

Cuenta coincidencias en una ventana por grupo:

```yaml
  group_by: user            # user | host | evidence_id | attrs.<clave>
  window_seconds: 120
  count: 3
  match: <condición>
```

Sin timestamps en todos los eventos del grupo, la ventana no se puede evaluar y se agrupa por orden de ingesta.

### `sequence`

Busca pasos ordenados del mismo grupo:

```yaml
  group_by: user
  window_seconds: 1800      # ventana máxima entre paso y paso
  steps:
    - name: acceso
      match: <condición>
    - name: empaquetado
      match: <condición>
    - name: transferencia
      match: <condición>
```

El motor busca la primera secuencia que completa desde cada evento inicial y avanza tras el último evento usado para evitar cadenas solapadas duplicadas.

## Condiciones (`match`)

Una condición es un objeto cuyas claves se combinan con AND:

| Clave | Valor |
|---|---|
| `sources` | lista de `auth`, `sudo`, `audit`, `journald`, `syslog` |
| `actions` | lista de acciones normalizadas |
| `actions_not` | lista de acciones excluidas |
| `users` | lista exacta de usuarios |
| `statuses` | lista (`success`, `failure`, `info`) |
| `parsed` | booleano |
| `target_re` | regex sobre `target` |
| `command_re` | regex sobre `attrs.command` o `target` si es `sudo_command` |
| `raw_re` | regex sobre la línea cruda |
| `user_re` | regex sobre `user` |
| `attrs_re` | diccionario `{clave: regex}` sobre `attrs` |
| `attrs_in` | diccionario `{clave: [valores]}` |
| `any_of` | lista de condiciones; se cumple si alguna se cumple |
| `none_of` | lista de condiciones; se cumple si ninguna se cumple |

Las regex son de Python; usa `(?i)` para insensibilidad a mayúsculas.

## Acciones normalizadas frecuentes

- **auth/syslog/journald**: `ssh_accepted`, `ssh_failed`, `ssh_invalid_user`, `ssh_disconnected`, `session_opened`, `session_closed`, `su_success`, `su_failed`, `sudo_command`, `sudo_failed`, `auth_failure`, `syslog`.
- **sudo**: `sudo_command` (con `attrs.command`, `attrs.target_user`, `attrs.tty`, `attrs.pwd`).
- **audit**: `audit_open`, `audit_openat`, `audit_read`, `audit_write`, `audit_execve`, `audit_execveat`, `audit_connect`, `audit_sendto`, `audit_unlink`, `audit_unlinkat`, `audit_rename`, `audit_chmod`, `audit_chown`, `audit_user_login`, etc. `attrs` incluye `syscall`, `syscall_name`, `comm`, `exe`, `key`, `uid`, `auid`, `paths`, `serial`, `record_types`.

## Hallazgos e IDs

Cada coincidencia produce un hallazgo con ID `f-<12 hex>` calculado como `sha256(case_id|rule_id|rule_version|evidence_id:line_no:seq ordenados)`. Si cambias la versión de la regla, los hallazgos nuevos tendrán otro ID; las notas y el triage antiguos quedan asociados al ID anterior (por eso conviene subir la versión solo con cambios de lógica).

Los hallazgos se recalculan en cada `sync_case`/`reindex`. Las notas y estados de triage se reconstruyen del ledger.

## Consejos para nuevas reglas

1. Empieza con severidad baja y sube solo si el patrón es específico.
2. Escribe la `explanation` como lectura para un analista, no como veredicto.
3. Añade un fixture sintético que dispare la regla y otro que no (evitar falsos positivos).
4. Prueba `pytest tests/test_rules_triage.py` y ejecuta `minisoc reindex` sobre un caso de prueba.
5. No uses la IA para decidir coincidencias: las reglas deben ser reproducibles offline.
