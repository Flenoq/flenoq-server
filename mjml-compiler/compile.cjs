"use strict";
// MJML's selector dependencies still import the node guards from domutils.
// domutils 4 moved them to domhandler; retain that compatibility while using
// the patched parser versions. Covered by the responsive-layout regression test.
const domutilsPath = require.resolve("domutils");
const domutils = require(domutilsPath);
const guards = require("domhandler");
require.cache[domutilsPath].exports = {
  ...domutils,
  isTag: guards.isTag, isCDATA: guards.isCDATA, isText: guards.isText,
  isComment: guards.isComment, isDocument: guards.isDocument,
  hasChildren: guards.hasChildren, findOneChild: (test, nodes) => nodes.find(test),
};
const mjml = require("mjml");
const { convert } = require("html-to-text");

// No filesystem includes, custom components or user-controlled compiler options.
async function main() {
  let input = "";
  for await (const chunk of process.stdin) {
    input += chunk;
    if (Buffer.byteLength(input) > 1024 * 1024) throw new Error("size");
  }
  const { source } = JSON.parse(input);
  if (typeof source !== "string" || /<\s*\/?\s*mj-include\b|<!\s*(doctype|entity)\b/i.test(source)) throw new Error("source");
  let result;
  try {
    result = await mjml(source, { validationLevel: "strict", ignoreIncludes: true, minify: false });
  } catch (err) {
    const raw = Array.isArray(err && err.errors) ? err.errors : [{ message: "invalid" }];
    const errors = raw.map(item => String(item.message || item.formattedMessage || "invalid").replace(/Line \d+ of .*? \(/, "Line (")).slice(0, 20);
    process.stdout.write(JSON.stringify({ errors }));
    process.exitCode = 1;
    return;
  }
  if (result.errors.length) {
    const errors = result.errors.map(item => String(item.message || item.formattedMessage || "invalid")).slice(0, 20);
    process.stdout.write(JSON.stringify({ errors }));
    process.exitCode = 1;
    return;
  }
  const text = convert(result.html, { wordwrap: 100, selectors: [{ selector: "img", format: "skip" }] });
  process.stdout.write(JSON.stringify({ html: result.html, text }));
}
main().catch(() => { process.exitCode = 1; });
