---
id: hunters/brief_injection
version: 1.0
schema: none
group: hunters
inputs:
---
injection: untrusted data that reaches an interpreter or a sensitive operation without
the right neutralisation. Look for SQL and NoSQL queries built from input, OS commands, eval and
dynamic code, server-side templates, HTML output (XSS), file system paths (traversal), outgoing
requests to input-controlled URLs (SSRF), XML parsers with external entities, unsafe
deserialisation, open redirects, header and log injection, and prototype pollution. Parameterised
queries, strict allow-lists and context-correct encoding are protections; partial escaping, deny
lists and client-side checks are not. Sink markers from the index and semgrep hits point at likely
places.
