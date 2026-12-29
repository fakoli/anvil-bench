# Using Anvil Bench

[Watch the two captioned walkthroughs](https://fakoli.github.io/anvil-bench/#films) or follow the bike club example below. If you need to set up a server, start with [the operator guide](getting-started.md).

## Channel and agents

Your **bench** is the workspace you enter after signing in. The first visit may provision it. A **channel** holds a team, history, files and a working directory. A **project** is one versioned PRD with its tasks and waves. A channel can hold multiple projects.

1. Open **Project chat**. Select **+** beside Channels. Enter `launch` and the goal “Plan the launch of a neighborhood bike club.”
2. Choose **Browse**. Select a parent or choose **New folder**, enter `Club projects` and select **Create folder**. Confirm **Use this folder**, then **Create channel**. Bench creates a private `launch` folder inside the parent on the server. The default also works. To change it later, use **Projects → Working directory** before adding files, folders or drafts.
3. Select **Add agent**. Give the PRD Lead the handle `lead`. Add a custom specialist called `motion` with the specialty “3D animation and camera direction”. Choose a local model for each. Open **Members** to see which agents belong to each person. Expand a card for usage, open the gear to change settings or select a name for its profile.
4. Send the following message. Mention an agent for a direct reply. The owner’s coordinator can help with unaddressed work requests and skips greetings.

> @coordinator Ask @lead for a five-word headline for our neighborhood bike club and @motion for a single camera move. Wait for both reports. Give me one short launch concept.

Unsent messages stay in this browser tab for each account, bench and channel. Refresh or switch back to pick up where you left off. A failed send keeps the draft. To discard it, select all the text in the message box and delete it. Signing out clears this tab’s drafts.

Use **Aa** in the message box to show formatting. Select a line and choose **Style** for a heading or paragraph. Select text to add emphasis, a list, a quote or code. **Preview** shows the formatted draft before sending. You can also type Markdown directly. Start a line with `## ` for a heading. Use single backticks around literal text or triple backticks on separate lines around a code block. Handles inside code do not call agents.

Long coordinator replies show up to eight source lines or 420 characters, whichever comes first. Choose **Show more** to read the rest or **Show less** to collapse it. The PRD action and questions remain available either way.

Open **Agent thread** under the response. The coordinator’s assignment and the two reports stay together. If a specialist fails, inspect the thread, check that the agent is active and retry. A direct message such as “@lead Ask me one question about the audience” gets a reply from that specialist. Use **My coordinator** for your personal agent or **All agents** for an intentional broadcast. Direct mentions are visible to the channel.

Type `/` at the start of a message to see commands. Use ↑ and ↓ to choose one, Tab to complete it, Enter to run it or Escape to close the list. Tap **/** beside **@** to open the menu while keeping your draft.

- `/clear` hides earlier messages in your view. New replies still appear. Use **Restore history** or `/restore` to bring them back. Switching channels or reloading also restores the history.
- `/projects` and `/members` open the channel panels.
- Channel owners with Projects enabled can use `/prd` to preview the latest eligible reply or `/prd #5` to pick reply 5.

Agent settings control the model, context ceiling, recent message count and lifetime. A zero history limit omits earlier messages. A zero lifetime keeps a regular agent until paused or archived. A context limit is a maximum per turn. The token counter tracks cumulative usage. Pausing stops new work. Archived profiles retain their history.

As the bench owner, open **Members** and clear **Limit tokens for my local agents** to remove the cumulative cap for your local agents in every channel on this bench, including project workers. Select **Resume** for any paused agent you want to run again. Usage still counts. Turning limits back on applies each saved budget to the full count. Context windows, lifetimes, guest agents and metered models keep their limits.

### Tune when an agent joins in

Open **Members**, choose the gear on an agent you own and set **Participation**. The same settings are available when adding an agent. Mentions, broadcasts and assignments work at every level.

| Level | When the agent may speak without a mention |
| --- | --- |
| Direct only | Wait for a request addressed to the agent. |
| Reserved | Help with a clear question, request or blocker. |
| Balanced | Add a high-value insight, including on a relevant link. |
| Proactive | Volunteer relevant evidence, risks or alternatives. |
| Collaborative | Build on the discussion with suggestions and next steps. |

The shared coordinator starts at Balanced. A specialist with **Research** or **Researcher** in its specialty starts at Proactive. Other bots start at Direct only. Project workers stay focused on assignments. Use **When to use this agent** to add specific topic words. For example, a motion designer might use “camera easing, storyboards, motion”. Bench selects at most one agent to consider joining in. Mention the agent when you need a definite response.

**Reply length** and **Ask follow-up questions** guide the model. Required project questions still apply. **Cooldown** spaces out unsolicited replies from that bot in that channel. The default is 60 seconds. Set it to 0 to turn it off. A bot may silently consider a message, which uses tokens.

Channel owners set **Members → Guest participation limit** for all guest bots in that channel. It starts at Direct only. The quieter of the two settings wins. The guest keeps their preference if the owner later raises the limit. Expand a bot’s card to see its effective level.

## Share a channel or a bench

Refresh the same tab to reopen the last bench and channel, including a shared channel. The draft and its post category stay with that channel. Choose **Back to my channels** to return to your previous conversation. If the invitation ends, Bench returns to a channel you can still access.

| Desired access | Owner | Teammate |
| --- | --- | --- |
| One channel | Choose **Invite** in chat, select a registered member, permissions and expiry, then **Grant channel access**. | Select the shared channel in the switcher. Other tools stay on your own bench. |
| The bench | Open **Share bench** and create a link with an expiry and use limit. Send it privately. | Sign in, open the link, select **Join bench** and switch benches. Select **Return to my bench** to go back. |

**Benches & Invites** lists channel access separately from whole-bench links. The owner can change permissions or revoke a grant under **Members → Edit or revoke**. All levels include channel history. Posting and bringing agents require the corresponding permission.

With permission, use **Add agent → From my bench** to bring a specialist. If the list is empty, first add a specialist on your own bench. It runs on the host bench with channel-local memory and allowed models. Private history stays home. The owner’s coordinator handles common work. Each participant can configure their own agents. The owner controls files, approvals and project execution.

Review active grants in the invitation controls. Revoking an invitation link prevents more redemptions. Remove an existing collaborator separately. Removing channel access also retires the visitor’s channel agents. People who already read or downloaded content can retain copies.

## Projects and review

### Choose a folder for new PRDs

Open **Projects → Working directory** as the channel owner.

- **New folder** creates a blank folder inside the channel. Enter a name and select **Create and use**.
- **Clone GitHub repo** accepts `owner/repo` or its HTTPS GitHub URL. Optionally give the folder a different name. For a private repository on an enabled personal bench, check **Private repo** to use the host's GitHub sign-in. Never paste a password or token. Select **Clone and use**.

The new folder becomes active when it’s ready. Switch between folders or return to **Channel default** with **Folder for new PRDs**. Each existing PRD stays in its original folder, including when you resume work.

Choose a repository whose contents may be shared in this channel. Members can see the repository name and project results. Bench imports the default branch once. It does not sync, push, fetch submodules or grant agents your GitHub access. Use a fresh folder name to import another copy.

### Plan from the active repository

1. As the channel owner, open **Projects → Working directory → Plan from repo**. Finish the prompt with the change you want and send it. To work directly with your lead, use **New project → Ask PRD Lead** or mention the agent in chat.
2. Try `@coordinator Review the active repo with the PRD Lead. Check how reservations expire, ask me about the deadline, and propose tasks and test waves.`
3. Check the **Read** line on the reply. It records the local commit and the lines supplied to the model. Ask about a specific path or function if something is missing. Answer in chat, then choose **PRD** on the latest answer.
4. Expand **Reviewed files** in Projects to check the draft’s sources. Resolve open questions and review the waves before approving. If you change the active folder or commit before saving, request another review.

The planners read selected committed excerpts. They skip uncommitted edits, links, hidden paths and many generated files. File filters cannot detect every sensitive value. Share only repositories suitable for the channel and its local models. Members can see the discussion and draft. Planning neither runs repository code nor changes source files.

### Give the planner evidence

Open **Projects → Files**. Upload a small UTF-8 text or Markdown file (4 KiB maximum), PNG or JPEG (320 KiB maximum and up to 4,096 pixels per side). Choose **Add to chat** and keep the inserted file reference in your message. A turn accepts up to three references. The selected model must support the input. Ask the planner to keep the relevant file references in the plan you will select. Verify the assignments in the draft. Workers receive assigned inputs only.

### Turn an answer into a PRD

1. Choose **PRD** on a coordinator or PRD Lead answer. Alternatively, send `/prd #5` for message 5. Selecting the same source opens its project. Use another answer to start a separate project. **Projects → All projects** lets you switch.
2. Open **Review PRD**. Answer every open question and **Save answers**. Check the new revision, including each task’s instructions and acceptance criteria. Edit an incomplete task while it is in draft. Answering or editing creates a revision that needs review.
   For a code task, expand **Repository edits**. Check the file list or enter up to seven relative paths, one per line, including any new source or test files. Choose the repository’s test suite and save the revision. Clearing the paths on a repository task switches it to a written deliverable.
3. Check **Scoring**. With the defaults, approval scores each task on six dimensions. Complexity maps to 2, 3, 5, 8 or 13 points. Five passes. Eight and thirteen trigger splitting. Turning automation off makes scoring or splitting manual.
4. Approve only a revision you accept. A split proposes separately claimable tasks and shows the replacements. Review and approve the revised PRD before starting. A plan can contain at most 16 tasks. Divide larger efforts into smaller projects.
5. Use isolated branches for repository edits. Shared mode runs other tasks one at a time. Open **Dynamic agent settings** to select the worker model, parallel limit, context ceiling, lifetime and idle timeout. The coordinator model is independent. Reserve agent slots for workers.
6. Choose **Start**. Approval alone runs no tasks. One project can run in a channel at a time. Tasks in the next wave wait for the previous wave to finish. **Pause** stops new claims while in-flight tasks settle. Correct the cause of a failure before choosing **Resume**.

### Choose tools and check context

Choose **Work tools** when adding an agent or editing its settings in **Members**. In **Projects → Dynamic agent settings**, select the tools the coordinator may assign. It can choose fewer or none for each task. Clear every box and save to turn them off. Expand **Skills**, **Plugins** or an MCP server to pick individual tools. **All** beside a server selects or clears every method on that server, even during a search. A dash means some methods are selected. Search appears for catalogs with more than eight entries. Saving clears unavailable tools. Choose up to 16 tools. When bringing an agent from another bench, select its tools again here.

Bench checks that every selected tool has room for its label and at least 64 bytes of content. Increase the context window or select fewer tools if saving fails. Regular bots default to 131,072 tokens. New channels give workers a 65,536-token ceiling. Both controls go up to 1,048,576. Choose a value your model route supports. Existing saved limits and cumulative token budgets still apply.

The bar in settings previews the maximum space shared by your selection. After a turn, open the agent profile or a task for the recorded breakdown. Each segment includes its label and reference text. Bench budgets one token per UTF-8 byte, so the percentages show a conservative share of the configured window. The model may use fewer tokens. The gray remainder includes all other prompt content and output space.

### Check what changed

Open **Projects → Review changes**. Check the test output, branch, commit and incoming diff. The first merge can include the project’s PRD. A failed test pauses the task before publication. Fix the cause and choose **Resume**.

- **Approve & merge** applies the reviewed change locally. The next wave waits for all its prerequisites.
- **Request changes** sends your notes to a worker for a fresh attempt. Review the new commit.
- **Reject** holds the task until you request changes. The channel’s main branch stays unchanged.

If Anvil has accepted the work but publication was interrupted, reopen the task and choose **Retry local merge**. This finishes the accepted change without generating a replacement. If Git cannot prepare a diff, have the operator restore a clean, compatible channel branch, then choose **Refresh diff** and review it again.

**Shared workspace → Local merge** defaults to owner review. You can opt into automatic local merges before Start. Tests run on the worker snapshot, without network access, installation steps or host caches. Choose Node’s test runner, npm test, Python unittest or Go. Provide dependencies in the repository when necessary. A successful npm command relies on the repository’s test script. Inspect the test coverage yourself.

Open a task for its assignment, acceptance criteria, score and saved output. Select the worker, or open **Members → Archived agents**. **Tasks** groups assignments, **Chat** shows recorded messages and **Files** opens individual patches. Review the actual test imports and implementation. Passing generated tests alone cannot establish that another task used the intended module.

A worker can take another matching assignment in the same project. New assignments receive a fresh brief. The default idle period is five minutes and the maximum lifetime is one hour. Project context includes the PRD when explicitly selected and within budget. Local branches and commits stay in the channel repository. Publishing to a remote remains a separate decision.

## When a control is unavailable

| Symptom | Check first |
| --- | --- |
| Projects or Browse missing | Ask the operator whether the daemon advertises `channelProjects`. Check that you own this bench. |
| Agent silent | Check its model, pause state, lifetime and usage in Members. Open the assignment thread before resending. |
| Empty or truncated draft | Request a shorter plan or increase the author’s context within policy. Retry the same source. |
| Cannot approve or start | Answer questions, refresh the latest revision, inspect scores, resolve splits and check available worker slots. |
| Scoring unavailable | Restore the configured Python scorer and retry scoring. |
| Work paused after a code check | Inspect the task failure, tests and imports. Have the operator check isolation support. Never disable isolation to get a green result. |
| Shared channel disappears | Check expiry or removal with the owner. Return to your own bench and refresh. |
