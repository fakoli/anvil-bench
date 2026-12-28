import { Fragment, memo, type ReactNode } from "react";
import type { Token, MarkedToken } from "marked";
import { isAddress, lexMessage } from "../../../adapters/pi-roam/swarm/chat-lexer.mjs";
import "./ChatMarkdown.css";

type Props = { body: string; id?: string; renderText?: (text: string, inLink: boolean) => ReactNode };

// Use only the lexer. HTML stays text and messages cannot load remote images.
export const ChatMarkdown = memo(function ChatMarkdown({ body, id, renderText }: Props) {
  function render(tokens: Token[], inLink = false): ReactNode {
    return tokens.map((token, i) => <Fragment key={i}>{node(token as MarkedToken, inLink)}</Fragment>);
  }
  function node(token: MarkedToken, inLink: boolean): ReactNode {
    switch (token.type) {
      case "space": case "def": return null;
      case "paragraph": return <p>{render(token.tokens, inLink)}</p>;
      case "heading": {
        const Heading = token.depth === 1 ? "h3" : token.depth === 2 ? "h4" : "h5";
        return <Heading>{render(token.tokens, inLink)}</Heading>;
      }
      case "blockquote": return <blockquote>{render(token.tokens, inLink)}</blockquote>;
      case "list": return token.ordered
        ? <ol start={token.start === "" ? 1 : token.start}>{render(token.items)}</ol> : <ul>{render(token.items)}</ul>;
      case "list_item": return <li>{render(token.tokens, inLink)}</li>;
      case "checkbox": return token.checked ? "☑ " : "☐ ";
      case "br": return <br />;
      case "hr": return <hr />;
      case "strong": return <strong>{render(token.tokens, inLink)}</strong>;
      case "em": return <em>{render(token.tokens, inLink)}</em>;
      case "del": return <del>{render(token.tokens, inLink)}</del>;
      case "code": return <pre><code>{token.text}</code></pre>;
      case "codespan": return <code>{token.text}</code>;
      case "link": {
        const label = isAddress(token) ? token.text : render(token.tokens, true);
        return !inLink && /^https?:\/\//i.test(token.href)
          ? <a href={token.href} title={token.href} rel="noopener noreferrer" target="_blank">{label}</a>
          : label;
      }
      case "table": return <div className="chat-table"><table>
        <thead><tr>{token.header.map((c,i) => <th key={i}>{render(c.tokens)}</th>)}</tr></thead>
        <tbody>{token.rows.map((row,i) => <tr key={i}>{row.map((c,j) => <td key={j}>{render(c.tokens)}</td>)}</tr>)}</tbody>
      </table></div>;
      case "text": return token.tokens ? render(token.tokens, inLink) : renderText?.(token.text, inLink) ?? token.text;
      case "escape": return token.text;
      default: return token.raw;
    }
  }
  let content: ReactNode;
  try {
    content = render(lexMessage(body));
  } catch {
    // A malformed or deeply nested post must not take down the feed.
    content = <pre>{body}</pre>;
  }
  return <div className="board-body chat-markdown" id={id}>{content}</div>;
});
