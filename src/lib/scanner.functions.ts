import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { ENGINE_IDS } from "./sentinel/types";

const inputSchema = z.object({
  target: z.string().trim().min(3).max(300),
  options: z.object({
    engines: z.record(z.enum(ENGINE_IDS),z.boolean()).optional(),
    requestBudget: z.number().int().min(20).max(220).optional(),
    maxPages: z.number().int().min(1).max(40).optional(),
    maxScripts: z.number().int().min(1).max(40).optional(),
    maxDepth: z.number().int().min(1).max(6).optional(),
    disabledModules: z.array(z.string().max(40)).max(40).optional(),
  }).optional(),
});

// Returns the report as a JSON string (evidence objects are free-form).
export const scanTarget = createServerFn({ method: "POST" })
  .inputValidator((data: unknown) => inputSchema.parse(data))
  .handler(async ({ data }): Promise<string> => {
    const { runScan } = await import("./scanner.server");
    return JSON.stringify(await runScan(data.target, data.options as import("./sentinel/types").ScanOptions | undefined));
  });
