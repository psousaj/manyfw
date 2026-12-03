# Contribution conventions

- Keep the core free of Docker clients and kernel-specific implementation.
  Preserve the separation between observation, policy normalization, planning,
  and transactional execution in the [architecture](../ARCHITECTURE.md).
  Prefer deterministic logic with injected OS and Docker adapters and mockable
  backend interfaces. An adapter's availability does not prove packet semantics.
- Keep public API and CLI behavior stable and documented. Update relevant
  documentation and CLI examples with behavior changes. Version breaking
  configuration changes under the [schema contract](../SPECIFICATION.md#schema-version).
- For behavior changes, add focused failing tests before implementation.
  Cover success, malformed input, OS/backend errors,
  restart or disconnect, and IPv4/IPv6 where applicable.
- Record the actual verification commands and results so a reviewer can
  reproduce them. Green required CI checks are part of delivery; local fixtures
  do not replace the [privileged evidence gates](../SECURITY.md#applyrollback-design-gate).
