// The literal-text check (LANG §5.3, §8), run by `npm run build`. UI text
// comes from a catalog (messages() in src/i18n.ts), never from markup, so
// this fails on letters in JSX text and on a literal aria-label, title,
// alt, placeholder or data-label value anywhere outside the arguments of
// messages(). A string a JSX expression renders as it stands ({"Text"},
// {ok ? "Yes" : "No"}, {shown && "Text"}) counts as JSX text. Text that is
// only "iam", the product's name, may stay. Inside the pl entry of a
// catalog it checks one Polish typography rule (LANG §5.7): a one-letter
// word (a, i, o, u, w, z) is followed by a no-break space (\u00a0 or
// &nbsp;), never a plain one, so it can't end a line. It parses TS and TSX
// with the parser Vite ships (Oxc), so it needs no package of its own; a
// self-test on a known sample runs first, so a parser change can't silently
// pass everything.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { parseSync } from "vite";

const attributes = new Set(["aria-label", "title", "alt", "placeholder", "data-label"]);
const allowed = new Set(["iam"]);
const letter = /\p{L}/u;
const loneLetter = /(?<![\p{L}\p{N}_])[aiouwz][ \t\r\n]/giu;

// rendered returns the string literals in expr that React would render as
// they are.
function rendered(expr) {
  switch (expr?.type) {
    case "Literal":
      return typeof expr.value === "string" && letter.test(expr.value) ? [expr] : [];
    case "TemplateLiteral":
      return expr.quasis.some((q) => letter.test(q.value.cooked ?? q.value.raw)) ? [expr] : [];
    case "ConditionalExpression":
      return [...rendered(expr.consequent), ...rendered(expr.alternate)];
    case "LogicalExpression":
      return expr.operator === "&&" ? rendered(expr.right) : [...rendered(expr.left), ...rendered(expr.right)];
    case "ParenthesizedExpression":
    case "TSAsExpression":
    case "TSNonNullExpression":
      return rendered(expr.expression);
    default:
      return [];
  }
}

// strings returns the text-bearing nodes under node with their text.
function strings(node, found = []) {
  if (Array.isArray(node)) {
    for (const child of node) strings(child, found);
  } else if (node !== null && typeof node === "object") {
    if (node.type === "Literal" && typeof node.value === "string") found.push([node, node.value]);
    if (node.type === "TemplateElement") found.push([node, node.value.cooked ?? node.value.raw]);
    if (node.type === "JSXText") found.push([node, node.value]);
    for (const [key, value] of Object.entries(node)) {
      if (key !== "type" && value && typeof value === "object") strings(value, found);
    }
  }
  return found;
}

// polish lists the one-letter words followed by a plain space in the pl
// entry of a messages() call (LANG §5.7).
function polish(call) {
  const catalog = call.arguments[0];
  const pl = catalog?.type === "ObjectExpression" && catalog.properties.find((p) => (p.key?.name ?? p.key?.value) === "pl");
  if (!pl) return [];
  return strings(pl.value).flatMap(([node, text]) =>
    [...text.matchAll(loneLetter)].map((m) => ({
      at: node.start,
      what: `Polish one-letter word "${m[0].trim()}" before a plain space; write \\u00a0 or &nbsp; (LANG §5.7)`,
    })),
  );
}

function attributeName(name) {
  return name.type === "JSXNamespacedName" ? `${name.namespace.name}:${name.name.name}` : name.name;
}

// problems lists the literal UI text and Polish spacing slips in one TS
// or TSX source.
export function problems(file, source) {
  const parsed = parseSync(file, source, { lang: file.endsWith(".tsx") ? "tsx" : "ts" });
  if (parsed.errors.length > 0) {
    return parsed.errors.map((e) => ({ at: e.labels?.[0]?.start ?? 0, what: `parse error: ${e.message}` }));
  }
  const found = [];
  const report = (node, what) => found.push({ at: node.start, what: `literal UI text, ${what} (LANG §5.3)` });

  function walk(node, inCatalog) {
    if (Array.isArray(node)) {
      for (const child of node) walk(child, inCatalog);
      return;
    }
    if (node === null || typeof node !== "object") return;
    if (node.type === "CallExpression" && node.callee.type === "Identifier" && node.callee.name === "messages") {
      found.push(...polish(node));
      walk(node.arguments, true);
      return;
    }
    if (!inCatalog) {
      if (node.type === "JSXText" && letter.test(node.value) && !allowed.has(node.value.trim())) {
        report(node, `JSX text ${JSON.stringify(node.value.trim())}`);
      }
      if (node.type === "JSXElement" || node.type === "JSXFragment") {
        for (const child of node.children) {
          if (child.type === "JSXExpressionContainer") {
            for (const lit of rendered(child.expression)) report(lit, `JSX text ${source.slice(lit.start, lit.end)}`);
          }
        }
      }
      if (node.type === "JSXAttribute" && attributes.has(attributeName(node.name)) && node.value) {
        const value = node.value.type === "JSXExpressionContainer" ? node.value.expression : node.value;
        for (const lit of rendered(value)) {
          report(lit, `${attributeName(node.name)}=${source.slice(lit.start, lit.end)}`);
        }
      }
    }
    for (const [key, value] of Object.entries(node)) {
      if (key !== "type" && value && typeof value === "object") walk(value, inCatalog);
    }
  }

  walk(parsed.program, false);
  return found;
}

// The self-test: six literals and two Polish spacing slips to find, and
// what may stay.
const sample = `
const t = messages({
  en: { a: <p title="Fine">Allowed {x}</p>, b: "a b", c: "i\u00a0o" },
  pl: { a: <p>Dozwolone w domu i&nbsp;tu</p>, b: \`z \${x}\`, c: "o\u00a0tym" },
});
export const A = () => (
  <div aria-label="Bad label" data-label={"Bad"} className="fine" title={\`Bad \${x}\`}>
    Bad text {ok ? "Bad" : t.a} {" "} {x && "Bad"} {y < 2 ? t.a : null}
    <span>iam</span> <img alt={t.a} placeholder="…" data-x="Fine" />
  </div>
);`;
const selfTest = problems("sample.tsx", sample);
if (selfTest.length !== 8) {
  console.error("check-text: the self-test found", selfTest, "instead of 8 problems; the check is broken");
  process.exit(1);
}

function sourceFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    if (e.isDirectory()) return sourceFiles(path);
    return /\.tsx?$/.test(e.name) ? [path] : [];
  });
}

const root = join(import.meta.dirname, "..");
let failed = 0;
for (const path of sourceFiles(join(root, "src"))) {
  const source = readFileSync(path, "utf8");
  for (const { at, what } of problems(path, source)) {
    const before = source.slice(0, at).split("\n");
    console.error(`${relative(root, path)}:${before.length}:${before.at(-1).length + 1}: ${what}`);
    failed++;
  }
}
if (failed > 0) {
  console.error(`check-text: ${failed} problem(s); take UI text from a messages() catalog, and follow LANG §5.7 in Polish.`);
  process.exit(1);
}
