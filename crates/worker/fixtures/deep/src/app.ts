import express from "express";
import { loadSession, requireStaff, requireUser } from "./middleware/session";
import { requestReset, resetPassword } from "./routes/account";
import { searchCustomers } from "./routes/customers";
import { downloadAttachment, downloadInvoice } from "./routes/files";
import { previewLabel, printLabel } from "./routes/labels";
import { listParcels, refundParcel, showParcel, updateNote } from "./routes/parcels";
import { health, rateTable, trackingPage } from "./routes/public";

export const app = express();
app.use(express.json());
app.use(loadSession);

app.get("/health", health);
app.get("/rates", rateTable);
app.get("/track", trackingPage);
app.post("/password/forgot", requestReset);
app.post("/password/reset", resetPassword);

app.get("/parcels", requireUser, listParcels);
app.get("/parcels/:id", requireUser, showParcel);
app.post("/parcels/:id/note", requireUser, updateNote);
app.post("/parcels/:id/refund", requireUser, refundParcel);
app.post("/labels/print", requireUser, printLabel);
app.post("/labels/preview", requireUser, previewLabel);
app.get("/attachments", requireUser, downloadAttachment);
app.get("/invoices", requireUser, downloadInvoice);

app.get("/customers", requireStaff, searchCustomers);
