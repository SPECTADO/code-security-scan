// Rule tests for packs/node-sql/rules/js-ts.yaml (semgrep --test). An annotation applies to the
// next line.
const req: any = {};
const prisma: any = {};
const Prisma: any = {};
const db: any = {};
const knex: any = {};
const sequelize: any = {};
const qb: any = {};
const User: any = {};
const repo: any = {};
const console: any = {};

export async function prismaRawUnsafeCases(id: string, sort: string, sql: string, parsed: any) {
  // ruleid: css.pack.node-sql.prisma-raw-unsafe
  await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE name = '${req.query.name}'`);
  // ruleid: css.pack.node-sql.prisma-raw-unsafe
  await prisma.$executeRawUnsafe("DELETE FROM t WHERE id = " + id);
  // ruleid: css.pack.node-sql.prisma-raw-unsafe
  await prisma.$queryRawUnsafe(sql, id);
  // ok: css.pack.node-sql.prisma-raw-unsafe
  await prisma.$queryRawUnsafe("SELECT * FROM users WHERE id = $1", id);
  // ok: css.pack.node-sql.prisma-raw-unsafe
  await prisma.$executeRawUnsafe("DELETE FROM sessions WHERE expired = true");
}

export async function prismaRawHelperCases(id: string, sort: string, sql: string, parsed: any) {
  // ruleid: css.pack.node-sql.prisma-raw-helper
  const a = Prisma.raw(`ORDER BY ${sort}`);
  // ruleid: css.pack.node-sql.prisma-raw-helper
  await prisma.$queryRaw(sql);
  // ruleid: css.pack.node-sql.prisma-raw-helper
  await prisma.$executeRaw("UPDATE t SET a = " + id);
  // ruleid: css.pack.node-sql.prisma-raw-helper
  await prisma.$queryRaw(`SELECT * FROM users WHERE id = ${id}`);
  // ok: css.pack.node-sql.prisma-raw-helper
  const b = Prisma.raw("DESC");
  // ok: css.pack.node-sql.prisma-raw-helper
  await prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`;
  // ok: css.pack.node-sql.prisma-raw-helper
  await prisma.$queryRaw(Prisma.sql`SELECT * FROM users WHERE id = ${id}`);
}

export function ormRawFragmentCases(id: string, sort: string, sql: string, parsed: any) {
  // ruleid: css.pack.node-sql.orm-raw-fragment
  knex("users").whereRaw(`name = '${req.query.name}'`);
  // ruleid: css.pack.node-sql.orm-raw-fragment
  knex("users").orderByRaw("created_at " + sort);
  // ruleid: css.pack.node-sql.orm-raw-fragment
  sequelize.literal(`LOWER(name) = '${id}'`);
  // ruleid: css.pack.node-sql.orm-raw-fragment
  qb.where(`user.name = '${id}'`);
  // ruleid: css.pack.node-sql.orm-raw-fragment
  qb.andWhere("user.id = " + id);
  // ok: css.pack.node-sql.orm-raw-fragment
  knex("users").whereRaw("name = ?", [id]);
  // ok: css.pack.node-sql.orm-raw-fragment
  qb.where("user.id = :id", { id });
  // ok: css.pack.node-sql.orm-raw-fragment
  qb.where("user.id = " + "1");
  // ok: css.pack.node-sql.orm-raw-fragment
  sequelize.literal("NOW()");
}

export function interpolatedCallCases(id: string, sort: string, sql: string, parsed: any) {
  // ruleid: css.pack.node-sql.sql-interpolated-calls
  db.all(`SELECT * FROM t WHERE a = '${id}'`, cb);
  // ruleid: css.pack.node-sql.sql-interpolated-calls
  db.run("DELETE FROM t WHERE id = " + id);
  // ruleid: css.pack.node-sql.sql-interpolated-calls
  this.db.prepare(`SELECT * FROM t WHERE a = ${id}`);
  // ok: css.pack.node-sql.sql-interpolated-calls
  db.all("SELECT * FROM t WHERE a = ?", [id], cb);
  // ok: css.pack.node-sql.sql-interpolated-calls
  cache.get(`user:${id}`);
  // ok: css.pack.node-sql.sql-interpolated-calls
  map.get("key" + id);
}
const cb: any = () => {};
const cache: any = {};
const map: any = {};

export async function massAssignmentCases(id: string, sort: string, sql: string, parsed: any) {
  // ruleid: css.pack.node-sql.mass-assignment-from-body
  await prisma.user.create({ data: req.body });
  // ruleid: css.pack.node-sql.mass-assignment-from-body
  await prisma.user.update({ where: { id }, data: { ...req.body } });
  // ruleid: css.pack.node-sql.mass-assignment-from-body
  await User.create(req.body);
  // ruleid: css.pack.node-sql.mass-assignment-from-body
  await repo.save(req.body);
  // ruleid: css.pack.node-sql.mass-assignment-from-body
  await knex("users").insert(req.body);
  // ok: css.pack.node-sql.mass-assignment-from-body
  await prisma.user.create({ data: { name: req.body.name, email: req.body.email } });
  // ok: css.pack.node-sql.mass-assignment-from-body
  await prisma.user.update({ where: { id }, data: parsed });
  // ok: css.pack.node-sql.mass-assignment-from-body
  await User.create({ name: req.body.name });
}

export async function filterFromRequestCases(id: string, sort: string, sql: string, parsed: any) {
  // ruleid: css.pack.node-sql.orm-filter-from-request
  await prisma.user.findMany({ where: req.query });
  // ruleid: css.pack.node-sql.orm-filter-from-request
  await prisma.post.findMany({ where: { published: true }, include: req.query.include });
  // ruleid: css.pack.node-sql.orm-filter-from-request
  await prisma.user.findMany(req.body);
  // ok: css.pack.node-sql.orm-filter-from-request
  await prisma.user.findMany({ where: { name: String(req.query.name) } });
  // ok: css.pack.node-sql.orm-filter-from-request
  await prisma.post.findMany({ where: { authorId: id }, include: { author: true } });
}

export async function pageSizeCases(id: string, sort: string, sql: string, parsed: any) {
  // ruleid: css.pack.node-sql.page-size-from-request
  await prisma.user.findMany({ take: Number(req.query.limit) });
  // ruleid: css.pack.node-sql.page-size-from-request
  await prisma.user.findMany({ skip: 0, take: parseInt(req.query.n, 10) });
  // ruleid: css.pack.node-sql.page-size-from-request
  await knex("users").limit(5).where({ limit: req.query.max });
  // ok: css.pack.node-sql.page-size-from-request
  await prisma.user.findMany({ take: Math.min(Number(req.query.limit), 100) });
  // ok: css.pack.node-sql.page-size-from-request
  await prisma.user.findMany({ take: 20 });
}
