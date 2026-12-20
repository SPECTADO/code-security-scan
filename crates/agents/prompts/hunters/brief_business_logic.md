---
id: hunters/brief_business_logic
version: 1.0
schema: none
group: hunters
inputs:
---
business_logic: flaws in the application's own rules across several steps:
prices, totals or discounts taken from the client, balances and quotas checked and updated without
atomicity (races), missing ownership checks between steps of a flow, state machines that can be
skipped or replayed, and limits that can be bypassed by repeating or reordering requests. Use the
Planner's flow, if given, as the starting point.
