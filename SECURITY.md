# Security

Report a problem privately through **Security → Report a vulnerability** on this repository.

## What Hares protects against

| Threat | Defence |
|---|---|
| A tool the agent should never have | Tools are hidden and refused unless the policy names them |
| A server that changes a tool after you approved it | Every definition is compared with its fingerprint in `hares.lock` |
| Text in a page or file that takes over the agent | After a tool marked `reads_untrusted` is called, tools marked `sensitive` close until a new session |
| Paths and addresses outside the allowed ones | Links and `..` are resolved first. Addresses must be https, on an allowed host and the standard port |
| A flood of text that pushes your instructions out of view | Each tool has a result size limit, one million bytes unless set |
| Credentials that leak through a tool | Masked in results, refused in arguments |
| A server that reads your environment | It receives a few basic variables and the ones the policy names |
| A server that speaks to the model or to you directly | Sampling, elicitation and every other request from the server are refused |
| Two programs reading one message differently | Repeated keys, odd ids and deep nesting are refused, and messages are written again before they are passed on |

## What it does not protect against

- **The server itself.** It runs with your user's rights and can read files or use the network without asking. Run servers you do not trust in a container.
- **Wrong marks.** The session rule works only if you mark the right tools. If in doubt, mark a tool as both.
- **Changes on disk between the check and the use.** A path can be replaced by a link after Hares checked it.
- **An approved host that forwards elsewhere.** Redirects happen inside the server, where Hares cannot see them.
- **Reworded attacks in the scanner.** It finds known phrases only. In our own test it missed all 14 reworded attacks.
- **Someone who can rewrite the whole log.** The chain shows edits, but a person with write access can build a new chain. Keep the last hash from `hares verify` somewhere else, and check later with `hares verify LOG --expect HASH`.
- **Other MCP features.** Resources and prompts are closed, and only servers that run as a local program are supported.
