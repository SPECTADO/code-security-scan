import Router from "@koa/router";
import { listOrders } from "./orders";

const router = new Router();

router.get("/orders", async (ctx) => {
  ctx.body = await listOrders(ctx.query.status as string);
});

router.post("/orders/:id/cancel", cancelOrder);

async function cancelOrder(ctx: any) {
  ctx.redirect(ctx.query.back);
}

export default router;
