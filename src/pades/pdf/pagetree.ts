// /Pages tree walk — Go reference pades/internal/core/suggest.go (walkPages, maxPageTreeNodes), APPEARANCE_SPEC §1.
// Its own module (reader only) so the /convert entry can count pages without the appearance code and font assets.

import { PdfError, PRef, type Value } from "./reader.js";

const MAX_DEPTH = 32;

/**
 * Go core.maxPageTreeNodes (APPEARANCE_SPEC §1): the most /Pages tree nodes one walk enters, 1 + 33 × 65 537 =
 * 2 162 722. Depth ≤ 32 alone does not bound a walk: a node listed as its own kid, a cycle between two nodes or a subtree
 * listed many times expands to 2^32+ nodes out of a few objects. A walk stops at the page limit (65 537 pages) and a page
 * is at depth ≤ 32, so a tree whose nodes all lead to pages has at most 33 × 65 537 nodes, whatever the fan-out.
 */
export const MAX_PAGE_TREE_NODES = 1 + 33 * ((1 << 16) + 1);

/** Nodes entered by one walkPages call (observable by tests). */
export interface PageTreeWalk {
  visits: number;
}

/**
 * Go core.walkPages — calls `page` for every /Type /Page node of the /Pages tree in /Kids order, depth ≤ 32 (root = 0);
 * `page` returns false to end the walk. Nodes are not deduplicated (the same /Page listed twice is two pages). Every
 * entered node — the root and each /Kids element, whatever its type, also past the depth limit — counts; entering the
 * node after the MAX_PAGE_TREE_NODES-th → PdfError (PDF_INVALID). A /Kids element that is a direct (inline) dictionary
 * of /Type /Page or /Pages → PdfError (ISO 32000-1 §7.7.3.2: kids are indirect; a direct page has no object number of
 * its own, so the widget's page revision would overwrite the object holding it); other direct kids are skipped. Objects
 * are read through the Reader's cache (each indirect object parsed once).
 */
export function walkPages(root: Value, page: (v: Value) => boolean, w: PageTreeWalk = { visits: 0 }): void {
  let done = false;
  const walk = (v: Value, depth: number, direct: boolean): void => {
    if (++w.visits > MAX_PAGE_TREE_NODES) {
      throw new PdfError(`/Pages tree has more than ${MAX_PAGE_TREE_NODES} nodes (a cycle or a subtree listed too often)`);
    }
    if (depth > MAX_DEPTH) return;
    const t = v.key("Type").name();
    if (direct && (t === "Page" || t === "Pages")) throw new PdfError(`direct (inline) /${t} kid in /Kids — kids must be indirect references`);
    if (t === "Page") done = !page(v);
    else if (t === "Pages") {
      const kids = v.key("Kids");
      const raw = kids.data;
      for (let i = 0; i < kids.len() && !done; i++) walk(kids.index(i), depth + 1, !(Array.isArray(raw) && raw[i] instanceof PRef));
    }
  };
  walk(root, 0, false);
}
