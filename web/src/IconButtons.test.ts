import ts from "typescript";
import { expect, it } from "vitest";

it("requires a name attribute on buttons containing only direct icons or symbols", () => {
  const files = import.meta.glob<string>(["./**/*.tsx", "!./**/*.test.tsx"], {
    eager: true, import: "default", query: "?raw",
  });
  const missing: string[] = [];
  let checked = 0;
  for (const [path, code] of Object.entries(files)) {
    const source = ts.createSourceFile(path, code, ts.ScriptTarget.Latest);
    function visit(node: ts.Node) {
      ts.forEachChild(node, visit);
      if (!ts.isJsxElement(node) || node.openingElement.tagName.getText(source) !== "button") return;
      const children = node.children.filter(child => !ts.isJsxText(child) || child.text.trim());
      const iconOnly = children.length > 0 && children.every(child => {
        if (ts.isJsxText(child)) return /^[+@×]$/.test(child.text.trim());
        if (ts.isJsxSelfClosingElement(child)) return child.tagName.getText(source) === "Icon";
        return ts.isJsxElement(child) && child.openingElement.tagName.getText(source) === "svg";
      });
      if (!iconOnly) return;
      checked++;
      const named = node.openingElement.attributes.properties.some(attr => {
        if (!ts.isJsxAttribute(attr) || !["aria-label", "aria-labelledby", "title"].includes(attr.name.getText(source)))
          return false;
        const value = attr.initializer && ts.isJsxExpression(attr.initializer)
          ? attr.initializer.expression : attr.initializer;
        return value && (!ts.isStringLiteralLike(value) || value.text.trim());
      });
      if (!named) missing.push(path + ":" + (source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1));
    }
    visit(source);
  }
  expect(checked).toBeGreaterThan(0);
  expect(missing).toEqual([]);
});
