import type { BoardPost, SwarmMember } from "./SwarmBoard";

export type ChannelPost = BoardPost & { thread?: BoardPost[] };

// chat: IDs are reserved by the daemon. Correlate by parent sequence, never by
// proximity or message text. Profiles and replay retain every original post.
export function channelTimeline(posts: BoardPost[], members: Map<string, SwarmMember>): ChannelPost[] {
  const roots = new Map<number, ChannelPost>();
  const timeline = new Map<number, ChannelPost>();
  for (const post of posts) {
    const link = /^chat:(\d+):([^:]+)(?::([a-z]+))?/.exec(post.requestId ?? "");
    const parent = link && roots.get(Number(link[1]));
    const step = link?.[3];
    const coordinator = members.get(post.from)?.roleId === "coordinator";
    // Untagged replies predate explicit assignment steps.
    if (parent && (step === "answer" || step === "outcome" || (!step && post.from === parent.from))) {
      timeline.delete(parent.seq);
      timeline.set(post.seq, { ...post, thread: parent.thread });
    } else if (parent && step !== "run" && step !== "direct" && step !== "assignment") {
      parent.thread!.push(post);
      roots.set(post.seq, parent);
      if (step === "error") parent.body = "I couldn’t finish this request. See the agent thread for details.";
    } else if (step === "run" || step === "assignment" ||
      (link && !step && coordinator && post.mentions.some(name => members.has(name) && name !== post.from))) {
      const targets = post.mentions.filter(name => members.has(name) && name !== post.from);
      const body = step === "run" ? post.body : "Working with " + targets.map(name => "@" + name).join(", ") + "…";
      const root = { ...post, body, thread: [post] };
      roots.set(post.seq, root);
      timeline.set(post.seq, root);
    } else {
      timeline.set(post.seq, post);
    }
  }
  return [...timeline.values()];
}
