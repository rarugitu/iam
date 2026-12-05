// The literal-text check (LANG §5.3, §8), run by `npm run build`. UI text
// comes from a catalog (messages() in src/i18n.ts), never from markup, so
// this fails on letters in JSX text and on a literal aria-label, title,
// alt, placeholder or data-label value anywhere outside the arguments of
// messages(). A string a JSX expression renders as it stands ({"Text"},
// {ok ? "Yes" : "No"}, {shown && "Text"}) counts as JSX text. Text that is
// only "iam", the product's name, may stay. It parses TSX with the parser
// Vite ships (Oxc), so it needs no package of its own; a self-test on a
// known sample runs first, so a parser change can't silently pass
// everything.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { parseSync } from "vite";

const attributes = new Set(["aria-label", "title", "alt", "placeholder", "data-label"]);
const allowed = new Set(["iam"]);
const letter = /\p{L}/u;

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

function attributeName(name) {
  return name.type === "JSXNamespacedName" ? `${name.namespace.name}:${name.name.name}` : name.name;
}

// problems lists the literal UI text in one TSX source.
export function problems(file, source) {
  const parsed = parseSync(file, source, { lang: "tsx" });
  if (parsed.errors.length > 0) {
    return parsed.errors.map((e) => ({ at: e.labels?.[0]?.start ?? 0, what: `parse error: ${e.message}` }));
  }
  const found = [];
  const report = (node, what) => found.push({ at: node.start, what });

  function walk(node, inCatalog) {
    if (Array.isArray(node)) {
      for (const child of node) walk(child, inCatalog);
      return;
    }
    if (node === null || typeof node !== "object") return;
    if (node.type === "CallExpression" && node.callee.type === "Identifier" && node.callee.name === "messages") {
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

// The self-test: six literals to find, and what may stay.
const sample = `
const t = messages({ en: { a: <p title="Fine">Allowed {x}</p> }, pl: { a: <p>Dozwolone</p> } });
export const A = () => (
  <div aria-label="Bad label" data-label={"Bad"} className="fine" title={\`Bad \${x}\`}>
    Bad text {ok ? "Bad" : t.a} {" "} {x && "Bad"} {y < 2 ? t.a : null}
    <span>iam</span> <img alt={t.a} placeholder="…" data-x="Fine" />
  </div>
);`;
const selfTest = problems("sample.tsx", sample);
if (selfTest.length !== 6) {
  console.error("check-text: the self-test found", selfTest, "instead of 6 literals; the check is broken");
  process.exit(1);
}

function tsxFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    if (e.isDirectory()) return tsxFiles(path);
    return e.name.endsWith(".tsx") ? [path] : [];
  });
}

const root = join(import.meta.dirname, "..");
let failed = 0;
for (const path of tsxFiles(join(root, "src"))) {
  const source = readFileSync(path, "utf8");
  for (const { at, what } of problems(path, source)) {
    const before = source.slice(0, at).split("\n");
    console.error(`${relative(root, path)}:${before.length}:${before.at(-1).length + 1}: literal UI text, ${what} (LANG §5.3)`);
    failed++;
  }
}
if (failed > 0) {
  console.error(`check-text: ${failed} literal text(s); take them from a messages() catalog.`);
  process.exit(1);
}
