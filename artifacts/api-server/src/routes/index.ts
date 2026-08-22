import { Router, type IRouter } from "express";
import healthRouter from "./health";
import analysisRunsRouter from "./analysis-runs";

const router: IRouter = Router();

router.use(healthRouter);
router.use(analysisRunsRouter);

export default router;
