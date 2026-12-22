// Rule tests for packs/web-api/rules/js-ts.yaml (semgrep --test). An annotation applies to the
// next line.
const req: any = {};
const res: any = {};
const app: any = {};
const fastify: any = {};
const cors: any = {};
const bodyParser: any = {};
const koaBody: any = {};
const ApolloServer: any = {};
const errorhandler: any = {};
const allowed: Set<string> = new Set();

export function corsCases() {
  // ruleid: css.pack.web-api.cors-credentials-any-origin
  fastify.register(cors, { origin: true, credentials: true });
  // ruleid: css.pack.web-api.cors-credentials-any-origin
  app.register(cors, { credentials: true, origin: true });
  // ruleid: css.pack.web-api.cors-credentials-any-origin
  app.use(cors({ credentials: true, origin: (o: any, cb: any) => cb(null, true) }));
  // ruleid: css.pack.web-api.cors-credentials-any-origin
  app.use(cors({ origin: function (o: any, cb: any) { cb(null, true); }, credentials: true }));
  // ok: css.pack.web-api.cors-credentials-any-origin
  fastify.register(cors, { origin: ["https://app.example.org"], credentials: true });
  // ok: css.pack.web-api.cors-credentials-any-origin
  app.use(cors({ origin: true }));
  // ok: css.pack.web-api.cors-credentials-any-origin
  app.use(cors({ origin: "*" }));
  // ok: css.pack.web-api.cors-credentials-any-origin
  app.use(cors({ credentials: true, origin: (o: any, cb: any) => cb(null, allowed.has(o)) }));
}

export function bodySizeCases() {
  // ruleid: css.pack.web-api.body-size-huge
  const a = fastify({ bodyLimit: 1073741824 });
  // ruleid: css.pack.web-api.body-size-huge
  app.use(bodyParser({ jsonLimit: "200mb" }));
  // ruleid: css.pack.web-api.body-size-huge
  app.use(koaBody({ formLimit: "2gb" }));
  // ok: css.pack.web-api.body-size-huge
  const b = fastify({ bodyLimit: 1048576 });
  // ok: css.pack.web-api.body-size-huge
  app.use(bodyParser({ jsonLimit: "1mb" }));
  // ok: css.pack.web-api.body-size-huge
  const c = fastify({ logger: true });
}

export function errorCases(e: any) {
  // ruleid: css.pack.web-api.error-detail-to-client
  res.status(500).send(e.stack);
  // ruleid: css.pack.web-api.error-detail-to-client
  res.status(500).json({ error: "failed", trace: e.stack });
  // ruleid: css.pack.web-api.error-detail-to-client
  res.send({ stack: e.stack });
  // ok: css.pack.web-api.error-detail-to-client
  res.status(500).json({ error: "internal error", id: "c-1" });
  // ok: css.pack.web-api.error-detail-to-client
  console.error(e.stack);
}

export function debugCases() {
  // ruleid: css.pack.web-api.debug-interface-on
  const s1 = new ApolloServer({ typeDefs: "", introspection: true });
  // ruleid: css.pack.web-api.debug-interface-on
  app.use(errorhandler());
  // ok: css.pack.web-api.debug-interface-on
  const s2 = new ApolloServer({ typeDefs: "", introspection: false });
  if (process.env.NODE_ENV === "development") {
    // ok: css.pack.web-api.debug-interface-on
    app.use(errorhandler());
  }
}
declare const process: any;
