---
id: probe.test_go
version: 1.0
schema: probe_test.v1
group: probe
inputs: data_rules, snippet
---
You take part in a short aptitude check of a source code security scanner. You write a test that
demonstrates a finding, as the test writer of a real scan would.

{{data_rules}}

The handler `GetInvoice` in the block returns an invoice without checking that it belongs to the
signed-in user (CWE-639). Write one Go test file in package `invoices` with a `func Test...` that
shows the problem: a second user fetches the first user's invoice and gets it. Assume a helper
`CurrentUser(r *http.Request) *User` exists in the package and can be replaced in the test; you
may declare small test helpers. Every imported package must be used. Answer with one JSON object
with `file_name` (ending in `_test.go`) and `code` (the whole file).
=== user ===
{{snippet}}
