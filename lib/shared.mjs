/* The copy the CLI shares with the setup page: shared.json is a byte-for-byte copy of the website's
   web/src/lib/labs/shared.json (checked by the website's tests). Read as a file, not a JSON import, so it loads the same way on
   every Node.js from the 20.3 floor up. */
import { readFileSync } from "node:fs";

export const SHARED = JSON.parse(readFileSync(new URL("./shared.json", import.meta.url), "utf8"));
