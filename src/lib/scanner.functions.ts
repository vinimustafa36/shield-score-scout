import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";

const inputSchema = z.object({
  target: z.string().trim().min(3).max(300),
});

// Returns the report as a JSON string (evidence objects are free-form).
export const scanTarget = createServerFn({ method: "POST" })
  .inputValidator((data: unknown) => inputSchema.parse(data))
  .handler(async ({ data }): Promise<string> => {
    const { runScan } = await import("./scanner.server");
    return JSON.stringify(await runScan(data.target));
  });
