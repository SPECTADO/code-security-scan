import Fastify from "fastify";
import rateLimit from "@fastify/rate-limit";
import { readFile } from "node:fs/promises";

const fastify = Fastify();
fastify.register(rateLimit, { max: 100 });

fastify.get("/items/:id", async (request, reply) => {
  return loadItem((request.params as any).id);
});

fastify.route({
  method: ["POST", "PUT"],
  url: "/items",
  preHandler: verifyToken,
  handler: saveItem,
});

async function loadItem(id: string) {
  return readFile(`/data/${id}.json`, "utf8");
}

async function saveItem(request: any, reply: any) {
  return loadItem(request.body.id);
}

function verifyToken(request: any, reply: any, done: () => void) {
  done();
}
