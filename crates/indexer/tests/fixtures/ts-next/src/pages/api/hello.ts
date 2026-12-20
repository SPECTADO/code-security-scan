import type { NextApiRequest, NextApiResponse } from "next";
import { withAuth } from "../../lib/auth";

async function handler(req: NextApiRequest, res: NextApiResponse) {
  res.redirect(String(req.query.next));
}

export default withAuth(handler);
