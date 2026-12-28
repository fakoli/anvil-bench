import { Lexer, type MarkedToken, type Token, type Tokens } from "marked";

export function lexMessage(body: string): Token[] {
  return Lexer.lex(body, { gfm: true, breaks: true });
}

// Bare links and autolinks display their address. Only explicit labels contain chat text.
export function isAddress(link: Tokens.Link): boolean {
  return !link.raw.startsWith("[") || link.text === link.href || /^https?:\/\//i.test(link.text);
}

export function messageProse(body: string): string {
  const parts: string[] = [];
  function visit(tokens: Token[]) {
    for (const token of tokens as MarkedToken[]) {
      switch (token.type) {
        case "list": visit(token.items); break;
        case "table":
          for (const row of [token.header, ...token.rows]) for (const cell of row) visit(cell.tokens);
          break;
        case "link":
          if (!isAddress(token)) visit(token.tokens);
          break;
        case "text":
          if (token.tokens) visit(token.tokens);
          else parts.push(token.text);
          break;
        case "paragraph": case "heading": case "list_item": case "blockquote":
        case "strong": case "em": case "del": visit(token.tokens); break;
      }
    }
  }
  try {
    visit(lexMessage(body));
  } catch {
    // A post that falls back to literal display must not trigger a broadcast.
    return "";
  }
  return parts.join("\n");
}
