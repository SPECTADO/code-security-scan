# Parcel desk

Web service of a parcel company. Customers sign in, follow their parcels, print labels, download
invoices and ask for refunds. Staff look up customers. Data is in PostgreSQL.

- `src/app.ts` connects the routes.
- `src/middleware/session.ts` reads the session cookie and checks who may call a route.
- Anyone on the internet can open the sign-in pages, the public tracking page and the rate table.
