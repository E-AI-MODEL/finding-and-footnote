// What stands behind the question mark of an address. Anybody can type or shorten a link, so a value of another kind never breaks a page:
// a number or a word such as "true" is read as text, and anything else is left out.
import { z } from "zod";

export const linkText = z.union([z.string(), z.number().transform(String), z.boolean().transform(String)]).optional().catch(undefined);
