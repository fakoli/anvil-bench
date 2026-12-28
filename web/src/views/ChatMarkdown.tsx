import { Fragment, memo, type ReactNode } from "react";
import { marked, type Token, type MarkedToken } from "marked";
import "./ChatMarkdown.css";

type Props = { body: string; id?: string; renderText?: (text: string) => ReactNode };

// Use only the lexer. HTML stays text and messages cannot load remote images.
export const ChatMarkdown = memo(function ChatMarkdown({ body, id, renderText }: Props) {
  function render(tokens: Token[]): ReactNode {
    return tokens.map((token, i) => <Fragment key={i}>{node(token as MarkedToken)}</Fragment>);
  }
  function node(token: MarkedToken): ReactNode {
    switch (token.type) {
      case "space": case "def": return null;
      case "paragraph": return <p>{render(token.tokens)}</p>;
      case "heading": {
        const Heading = token.depth === 1 ? "h3" : token.depth === 2 ? "h4" : "h5";
        return <Heading>{render(token.tokens)}</Heading>;
      }
      case "blockquote": return <blockquote>{render(token.tokens)}</blockquote>;
      case "list": return token.ordered
        ? <ol start={token.start || 1}>{render(token.items)}</ol> : <ul>{render(token.items)}</ul>;
      case "list_item": return <li>{render(token.tokens)}</li>;
      case "checkbox": return token.checked ? "☑ " : "☐ ";
      case "br": return <br />;
      case "hr": return <hr />;
      case "strong": return <strong>{render(token.tokens)}</strong>;
      case "em": return <em>{render(token.tokens)}</em>;
      case "del": return <del>{render(token.tokens)}</del>;
      case "code": return <pre><code>{token.text}</code></pre>;
      case "codespan": return <code>{token.text}</code>;
      case "link": return /^https?:\/\//i.test(token.href)
        ? <a href={token.href} title={token.href} rel="noopener noreferrer" target="_blank">{token.text}</a>
        : token.raw;
      case "table": return <div className="chat-table"><table>
        <thead><tr>{token.header.map((c,i) => <th key={i}>{render(c.tokens)}</th>)}</tr></thead>
        <tbody>{token.rows.map((row,i) => <tr key={i}>{row.map((c,j) => <td key={j}>{render(c.tokens)}</td>)}</tr>)}</tbody>
      </table></div>;
      case "text": return token.tokens ? render(token.tokens) : renderText?.(token.text) ?? token.text;
      case "escape": return token.text;
      default: return token.raw;
    }
  }
  let content: ReactNode;
  try {
    content = render(marked.lexer(body, { gfm: true, breaks: true }));
  } catch {
    // A malformed or deeply nested post must not take down the feed.
    content = <pre>{body}</pre>;
  }
  return <div className="board-body chat-markdown" id={id}>{content}</div>;
});
