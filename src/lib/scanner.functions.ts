import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";

import type { ScanReport } from "./scanner-types";

const inputSchema = z.object({
  target: z.string().trim().min(3).max(300),
});

export const scanTarget = createServerFn({ method: "POST" })
  .inputValidator((data: unknown) => inputSchema.parse(data))
  .handler(async ({ data }): Promise<ScanReport> => {
    const { runScan } = await import("./scanner.server");
    return runScan(data.target);
  });
