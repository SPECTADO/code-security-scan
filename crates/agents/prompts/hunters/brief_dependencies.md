---
id: hunters/brief_dependencies
version: 1.0
schema: none
group: hunters
inputs:
---
dependencies: known-vulnerable third-party packages reported by trivy. For each
reported package decide whether the vulnerable function or feature is actually used by the
application and reachable from an entry point. Cite the import and the call site. A package that is
installed but never imported, or whose vulnerable feature is not used, is dismissed with that
reason.
