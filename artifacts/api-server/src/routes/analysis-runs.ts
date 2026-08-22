import { Router, type IRouter } from "express";
import { desc } from "drizzle-orm";
import { db, analysisRunsTable } from "@workspace/db";
import {
  CreateAnalysisRunBody,
  ListAnalysisRunsResponse,
  CreateAnalysisRunResponse,
} from "@workspace/api-zod";

const router: IRouter = Router();

router.get("/analysis-runs", async (_req, res): Promise<void> => {
  const runs = await db
    .select()
    .from(analysisRunsTable)
    .orderBy(desc(analysisRunsTable.createdAt))
    .limit(20);
  res.json(ListAnalysisRunsResponse.parse(runs));
});

router.post("/analysis-runs", async (req, res): Promise<void> => {
  const parsed = CreateAnalysisRunBody.safeParse(req.body);
  if (!parsed.success) {
    req.log.warn({ errors: parsed.error.message }, "Invalid analysis run");
    res.status(400).json({ error: parsed.error.message });
    return;
  }

  const [run] = await db.insert(analysisRunsTable).values(parsed.data).returning();
  res.status(201).json(CreateAnalysisRunResponse.parse(run));
});

export default router;