import { createInsertSchema } from "drizzle-zod";
import { integer, pgTable, real, serial, text, timestamp } from "drizzle-orm/pg-core";
import { z } from "zod/v4";

export const analysisRunsTable = pgTable("analysis_runs", {
  id: serial("id").primaryKey(),
  fileName: text("file_name").notNull(),
  totalFlows: integer("total_flows").notNull(),
  detectedAttacks: integer("detected_attacks").notNull(),
  benignFlows: integer("benign_flows").notNull(),
  attackRate: real("attack_rate").notNull(),
  precision: real("precision").notNull(),
  recall: real("recall").notNull(),
  f1: real("f1").notNull(),
  modelName: text("model_name").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

export const insertAnalysisRunSchema = createInsertSchema(analysisRunsTable).omit({
  id: true,
  createdAt: true,
});
export type InsertAnalysisRun = z.infer<typeof insertAnalysisRunSchema>;
export type AnalysisRun = typeof analysisRunsTable.$inferSelect;