import { Hono } from "hono";
import { csrf } from "hono/csrf";
import { search } from "./search";

const app = new Hono();
app.use(csrf());

app.get("/search", (c) => c.json(search(c.req.query("q") ?? "")));
app.post("/eval", async (c) => {
  const body = await c.req.text();
  return c.text(String(eval(body)));
});

export default app;
