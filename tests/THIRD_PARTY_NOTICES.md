# Third-Party Notices (Tests Only)

The runtime package (`src/unpackguard/`) has **zero third-party dependencies** and contains no third-party code.

The test suite includes one vendored JSON Schema file for offline SARIF 2.1.0 validation:

- **`tests/sarif-2.1.0.json`**
  - Source: OASIS Static Analysis Results Interchange Format (SARIF) Version 2.1.0 JSON Schema (`https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json`)
  - Copyright © OASIS Open. Used solely for offline schema validation during testing; not shipped in built wheels.
